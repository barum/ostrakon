// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

// KMAC256 (NIST SP 800-185 §4.3) over the standard library's cSHAKE256 (crypto/sha3), and the
// SP 800-185 §2.3 encoders it needs. SHAKE256 is the standard library's too. Nothing here
// re-implements Keccak (umbrella invariant 7: no new dependency, stdlib only).

import (
	"crypto/sha3"
	"encoding/binary"
)

const rate256 = 136 // cSHAKE256 rate in bytes (capacity 512 bits)

// LeftEncode is SP 800-185 left_encode(x).
func LeftEncode(x uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], x)
	i := 0
	for i < 7 && b[i] == 0 {
		i++
	}
	return append([]byte{byte(8 - i)}, b[i:]...)
}

// RightEncode is SP 800-185 right_encode(x).
func RightEncode(x uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], x)
	i := 0
	for i < 7 && b[i] == 0 {
		i++
	}
	return append(append([]byte{}, b[i:]...), byte(8-i))
}

// EncodeString is SP 800-185 encode_string(s) = left_encode(8·len(s)) ‖ s.
func EncodeString(s []byte) []byte {
	return append(LeftEncode(uint64(len(s))*8), s...)
}

func bytepad(x []byte, w int) []byte {
	z := append(LeftEncode(uint64(w)), x...)
	if r := len(z) % w; r != 0 {
		z = append(z, make([]byte, w-r)...)
	}
	return z
}

// KMAC256 returns KMAC256(key, data, 8·outLen, custom) (SP 800-185 §4.3). outLen must not be
// negative.
func KMAC256(key, data []byte, outLen int, custom []byte) []byte {
	h := sha3.NewCSHAKE256([]byte("KMAC"), custom)
	h.Write(bytepad(EncodeString(key), rate256))
	h.Write(data)
	h.Write(RightEncode(uint64(outLen) * 8))
	out := make([]byte, outLen)
	h.Read(out)
	return out
}

// SHAKE256 returns outLen bytes of SHAKE256(data) from the standard library.
func SHAKE256(data []byte, outLen int) []byte {
	return sha3.SumSHAKE256(data, outLen)
}
