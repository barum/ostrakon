// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/big"
)

// FF1 is format-preserving encryption per NIST SP 800-38G §5.1 (Algorithms 7 and 8) with AES-256
// from the standard library (crypto/aes). It is PRP MODE 0x02 of SPEC §4.2. No FIPS claim (SPEC §2).
//
// Limits enforced (SPEC §4.2; SP 800-38G Rev. 1 2nd public draft): 2 ≤ radix ≤ 2^16,
// radix^minlen ≥ 1 000 000, 2 ≤ minlen ≤ len ≤ maxlen < 2^32, every numeral below the radix and a
// tweak of at most FF1MaxTweakLen bytes. A violation on Encrypt input is ErrIndexRange, on Decrypt
// input ErrCodeRange; a bad radix is ErrIndexRange. Numeral arithmetic uses math/big, so maxlen is
// the SP 800-38G bound 2^32 − 1, as in the Python reference.
type FF1 struct {
	block  cipher.Block
	radix  uint32
	minlen int
}

const (
	// FF1MaxTweakLen is the maxTlen this implementation states, in bytes.
	FF1MaxTweakLen = 256
	// FF1MaxLen is the largest numeral string length (2^32 − 1).
	FF1MaxLen    = 1<<32 - 1
	ff1MinDomain = 1_000_000
)

// NewFF1 builds FF1 over AES-256 with the given radix. ErrFF1KeyLen for a key that is not 32
// bytes; ErrIndexRange for a radix outside [2, 2^16].
func NewFF1(key []byte, radix uint32) (*FF1, error) {
	if len(key) != 32 {
		return nil, ErrFF1KeyLen
	}
	if radix < 2 || radix > 1<<16 {
		return nil, ErrIndexRange
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	minlen := 0
	for n, p := 1, uint64(radix); n <= 20; n, p = n+1, p*uint64(radix) {
		if p >= ff1MinDomain {
			minlen = n
			break
		}
	}
	if minlen < 2 {
		minlen = 2
	}
	return &FF1{block: b, radix: radix, minlen: minlen}, nil
}

// Radix returns the radix.
func (f *FF1) Radix() uint32 { return f.radix }

// MinLen returns minlen, the smallest numeral string length with radix^minlen ≥ 10^6 (at least 2).
func (f *FF1) MinLen() int { return f.minlen }

type ff1Setup struct {
	tweak []byte
	u, v  int
	b, d  int
	p     []byte
	r     *big.Int
}

func (f *FF1) setup(tweak []byte, x []uint32, rangeErr error) (*ff1Setup, error) {
	n := len(x)
	if n < f.minlen || uint64(n) > FF1MaxLen {
		return nil, rangeErr
	}
	if len(tweak) > FF1MaxTweakLen {
		return nil, rangeErr
	}
	for _, d := range x {
		if d >= f.radix {
			return nil, rangeErr
		}
	}
	u := n / 2
	v := n - u
	r := new(big.Int).SetUint64(uint64(f.radix))
	rv := new(big.Int).Exp(r, big.NewInt(int64(v)), nil)
	rv.Sub(rv, big.NewInt(1))
	b := (rv.BitLen() + 7) / 8
	d := 4*((b+3)/4) + 4
	p := make([]byte, 16)
	p[0], p[1], p[2] = 1, 2, 1
	p[3], p[4], p[5] = byte(f.radix>>16), byte(f.radix>>8), byte(f.radix)
	p[6], p[7] = 10, byte(u%256)
	binary.BigEndian.PutUint32(p[8:12], uint32(n))
	binary.BigEndian.PutUint32(p[12:16], uint32(len(tweak)))
	return &ff1Setup{tweak: tweak, u: u, v: v, b: b, d: d, p: p, r: r}, nil
}

func (f *FF1) num(x []uint32) *big.Int {
	v := new(big.Int)
	r := new(big.Int).SetUint64(uint64(f.radix))
	for _, d := range x {
		v.Mul(v, r)
		v.Add(v, new(big.Int).SetUint64(uint64(d)))
	}
	return v
}

func (f *FF1) str(x *big.Int, m int) []uint32 {
	out := make([]uint32, m)
	r := new(big.Int).SetUint64(uint64(f.radix))
	x = new(big.Int).Set(x)
	rem := new(big.Int)
	for i := m - 1; i >= 0; i-- {
		x.DivMod(x, r, rem)
		out[i] = uint32(rem.Uint64())
	}
	return out
}

// prf is the CBC-MAC of SP 800-38G (data is a multiple of 16 bytes).
func (f *FF1) prf(data []byte) []byte {
	y := make([]byte, 16)
	for off := 0; off < len(data); off += 16 {
		for i := 0; i < 16; i++ {
			y[i] ^= data[off+i]
		}
		f.block.Encrypt(y, y)
	}
	return y
}

func (f *FF1) y(s *ff1Setup, i int, x []uint32) *big.Int {
	t := len(s.tweak)
	pad := ((-t-s.b-1)%16 + 16) % 16
	q := make([]byte, 0, t+pad+1+s.b)
	q = append(q, s.tweak...)
	q = append(q, make([]byte, pad)...)
	q = append(q, byte(i))
	q = s.appendFixed(q, f.num(x), s.b)
	r := f.prf(append(append([]byte{}, s.p...), q...))
	buf := append([]byte{}, r...)
	for j := uint64(1); len(buf) < s.d; j++ {
		blk := append([]byte{}, r...)
		var jb [8]byte
		binary.BigEndian.PutUint64(jb[:], j)
		for k := 0; k < 8; k++ {
			blk[8+k] ^= jb[k]
		}
		f.block.Encrypt(blk, blk)
		buf = append(buf, blk...)
	}
	return new(big.Int).SetBytes(buf[:s.d])
}

// appendFixed appends x as exactly n big-endian bytes (x < 256^n by construction).
func (s *ff1Setup) appendFixed(dst []byte, x *big.Int, n int) []byte {
	out := make([]byte, n)
	return append(dst, x.FillBytes(out)...)
}

func (s *ff1Setup) modulus(m int) *big.Int {
	return new(big.Int).Exp(s.r, big.NewInt(int64(m)), nil)
}

// Encrypt returns FF1.Encrypt(K, tweak, x) (SP 800-38G Algorithm 7).
func (f *FF1) Encrypt(tweak []byte, x []uint32) ([]uint32, error) {
	s, err := f.setup(tweak, x, ErrIndexRange)
	if err != nil {
		return nil, err
	}
	a := append([]uint32{}, x[:s.u]...)
	b := append([]uint32{}, x[s.u:]...)
	for i := 0; i < 10; i++ {
		m := s.u
		if i%2 == 1 {
			m = s.v
		}
		c := f.num(a)
		c.Add(c, f.y(s, i, b))
		c.Mod(c, s.modulus(m))
		a, b = b, f.str(c, m)
	}
	return append(a, b...), nil
}

// Decrypt returns FF1.Decrypt(K, tweak, x) (SP 800-38G Algorithm 8).
func (f *FF1) Decrypt(tweak []byte, x []uint32) ([]uint32, error) {
	s, err := f.setup(tweak, x, ErrCodeRange)
	if err != nil {
		return nil, err
	}
	a := append([]uint32{}, x[:s.u]...)
	b := append([]uint32{}, x[s.u:]...)
	for i := 9; i >= 0; i-- {
		m := s.u
		if i%2 == 1 {
			m = s.v
		}
		c := f.num(b)
		c.Sub(c, f.y(s, i, a))
		c.Mod(c, s.modulus(m)) // Euclidean modulus: never negative
		b, a = a, f.str(c, m)
	}
	return append(a, b...), nil
}
