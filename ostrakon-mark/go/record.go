// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

import (
	"encoding/base64"
	"math/big"
	"math/bits"
	"strings"
)

const (
	// RecordB64Len is the length of the SPEC §6 Base64URL record string (no padding).
	RecordB64Len = 22
	// RecordB32Len is the length of the SPEC §6 Crockford record string (128 bits + 2 zero pad bits).
	RecordB32Len = 26
	textBodyLen  = 13 // SPEC §7: 64 bits + 1 zero pad bit
	crockford    = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"
	b64URL       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// Record is a decoded SPEC §6 record: ATAG(6) ‖ VARIANT ‖ PROFILE ‖ MODE ‖ EPOCH(2) ‖ CODE(5).
type Record struct {
	ATag    [6]byte
	Profile byte
	Mode    byte
	Epoch   uint16
	Code    uint64
}

// Bytes returns the 16-byte wire form of a valid record: ErrUnknownProfile, ErrUnknownMode or
// ErrCodeRange (a code of 2^40 or more is never truncated) otherwise, as EncodeRecord.
func (r Record) Bytes() ([RecordLen]byte, error) {
	if _, err := Context(r.Profile, r.Mode, r.Epoch); err != nil {
		return [RecordLen]byte{}, err
	}
	if err := checkCode(r.Code); err != nil {
		return [RecordLen]byte{}, err
	}
	return r.bytes(), nil
}

func (r Record) bytes() [RecordLen]byte {
	var out [RecordLen]byte
	copy(out[:6], r.ATag[:])
	out[6] = Variant
	out[7] = r.Profile
	out[8] = r.Mode
	out[9], out[10] = byte(r.Epoch>>8), byte(r.Epoch)
	putCode(out[11:], r.Code)
	return out
}

// EncodeRecord returns the record of (asset, profile, mode, epoch, code). ErrUnknownProfile,
// ErrUnknownMode, then ErrCodeRange.
func EncodeRecord(assetID []byte, profile, mode byte, epoch uint16, code uint64) ([RecordLen]byte, error) {
	if _, err := Context(profile, mode, epoch); err != nil {
		return [RecordLen]byte{}, err
	}
	if err := checkCode(code); err != nil {
		return [RecordLen]byte{}, err
	}
	return Record{AssetTag(assetID), profile, mode, epoch, code}.bytes(), nil
}

// DecodeRecord parses a record. Structural checks only (no key), in this order: ErrInvalidLen,
// ErrUnknownVariant (every byte but 0x05), ErrUnknownProfile (including the retired v0 bytes
// 0x01–0x05, so a v0 record is never misread), ErrUnknownMode.
func DecodeRecord(raw []byte) (Record, error) {
	if len(raw) != RecordLen {
		return Record{}, ErrInvalidLen
	}
	if raw[6] != Variant {
		return Record{}, ErrUnknownVariant
	}
	if err := checkProfile(raw[7]); err != nil {
		return Record{}, err
	}
	if err := checkMode(raw[8]); err != nil {
		return Record{}, err
	}
	var r Record
	copy(r.ATag[:], raw[:6])
	r.Profile, r.Mode = raw[7], raw[8]
	r.Epoch = uint16(raw[9])<<8 | uint16(raw[10])
	for _, b := range raw[11:] {
		r.Code = r.Code<<8 | uint64(b)
	}
	return r, nil
}

// MarkForRecord opens a record with the key service's view of the asset: assetKeys maps epoch to
// K_asset. Returns the codec and the code; the DecodeRecord errors first, then ErrUnknownEpoch when
// the epoch has no key (SPEC §3, §6). Checking that the ATAG names the intended asset is the
// caller's job.
func MarkForRecord(raw []byte, assetKeys map[uint16][]byte) (*Mark, uint64, error) {
	r, err := DecodeRecord(raw)
	if err != nil {
		return nil, 0, err
	}
	key, ok := assetKeys[r.Epoch]
	if !ok {
		return nil, 0, ErrUnknownEpoch
	}
	m, err := New(key, r.Profile, r.Mode, r.Epoch)
	if err != nil {
		return nil, 0, err
	}
	return m, r.Code, nil
}

// RecordToBase64URL returns the 22-character Base64URL (URL-safe alphabet, no padding) of a valid
// record (the DecodeRecord errors otherwise).
func RecordToBase64URL(raw []byte) (string, error) {
	if _, err := DecodeRecord(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// RecordFromBase64URL is the strict SPEC §6 Base64URL decode: exactly 22 URL-safe symbols or
// ErrBadText; the 4 pad bits must be zero (ErrNoncanonical); then the DecodeRecord checks.
func RecordFromBase64URL(s string) ([]byte, error) {
	if len(s) != RecordB64Len {
		return nil, ErrBadText
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(b64URL, s[i]) < 0 {
			return nil, ErrBadText
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrBadText
	}
	if base64.RawURLEncoding.EncodeToString(raw) != s {
		return nil, ErrNoncanonical
	}
	if _, err := DecodeRecord(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// RecordToCrockford returns the 26-character upper-case Crockford Base32 (128 bits + 2 zero pad
// bits) of a valid record (the DecodeRecord errors otherwise).
func RecordToCrockford(raw []byte) (string, error) {
	if _, err := DecodeRecord(raw); err != nil {
		return "", err
	}
	v := new(big.Int).SetBytes(raw)
	v.Lsh(v, 2)
	out := make([]byte, RecordB32Len)
	mask := big.NewInt(31)
	t := new(big.Int)
	for i := RecordB32Len - 1; i >= 0; i-- {
		out[i] = crockford[t.And(v, mask).Uint64()]
		v.Rsh(v, 5)
	}
	return string(out), nil
}

func crockfordRecordSymbol(c byte) int {
	switch c {
	case 'I', 'i', 'L', 'l':
		return 1
	case 'O', 'o':
		return 0
	}
	if c >= 'a' && c <= 'z' {
		c -= 'a' - 'A'
	}
	if i := strings.IndexByte(crockford[:32], c); i >= 0 {
		return i
	}
	return -1
}

// RecordFromCrockford is the strict SPEC §6 Crockford decode: exactly 26 data symbols
// (case-insensitive, I/L = 1, O = 0; no whitespace or hyphens) or ErrBadText; the low 2 pad bits
// must be zero (ErrNoncanonical); then the DecodeRecord checks.
func RecordFromCrockford(s string) ([]byte, error) {
	if len(s) != RecordB32Len {
		return nil, ErrBadText
	}
	v := new(big.Int)
	for i := 0; i < len(s); i++ {
		d := crockfordRecordSymbol(s[i])
		if d < 0 {
			return nil, ErrBadText
		}
		v.Lsh(v, 5)
		v.Or(v, big.NewInt(int64(d)))
	}
	if v.Bit(0) != 0 || v.Bit(1) != 0 {
		return nil, ErrNoncanonical
	}
	v.Rsh(v, 2)
	raw := v.FillBytes(make([]byte, RecordLen))
	if _, err := DecodeRecord(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// Text is the content of the SPEC §7 human text form.
type Text struct {
	Profile byte
	Mode    byte
	Epoch   uint16
	Code    uint64
}

func textBody(mode byte, epoch uint16, code uint64) uint64 {
	return uint64(mode)<<56 | uint64(epoch)<<40 | code
}

// textCheck is CROCKFORD[((profile << 64) | body) mod 37].
func textCheck(profile byte, body uint64) byte {
	return crockford[bits.Rem64(uint64(profile), body, 37)]
}

// ToText returns the SPEC §7 text form MS40-<13 Crockford symbols>-<mod-37 check> of
// (profile, mode, epoch, code). ErrUnknownProfile, ErrUnknownMode, then ErrCodeRange.
func ToText(profile, mode byte, epoch uint16, code uint64) (string, error) {
	if _, err := Context(profile, mode, epoch); err != nil {
		return "", err
	}
	if err := checkCode(code); err != nil {
		return "", err
	}
	name, _ := ProfileName(profile)
	body := textBody(mode, epoch, code)
	chars := make([]byte, textBodyLen)
	// v = body << 1 (one zero pad bit: 65 bits = 13 symbols); symbol i = (v >> 5(12 − i)) & 31.
	for i := 0; i < textBodyLen-1; i++ {
		chars[i] = crockford[(body>>(5*(textBodyLen-1-i)-1))&31]
	}
	chars[textBodyLen-1] = crockford[(body<<1)&31]
	return name + "-" + string(chars) + "-" + string(textCheck(profile, body)), nil
}

// FromText parses the SPEC §7 text form.
//
// Grammar (the v0 §7 decoding grammar, carried over): a non-ASCII byte is ErrBadText; leading and
// trailing SP/HT/LF/CR only are stripped; the rest is upper-cased, then O → 0 and I/L → 1; exactly
// three '-'-separated fields (a registered profile name, 13 of the 32 Crockford data symbols, one
// check character) or ErrBadText; a non-zero pad bit is ErrNoncanonical; a check character other
// than the expected mod-37 symbol is ErrBadCheck; a MODE byte this implementation does not
// implement is ErrUnknownMode (checked after the check symbol).
func FromText(text string) (Text, error) {
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			return Text{}, ErrBadText
		}
	}
	t := strings.ToUpper(strings.Trim(text, " \t\n\r"))
	t = strings.NewReplacer("O", "0", "I", "1", "L", "1").Replace(t)
	parts := strings.Split(t, "-")
	if len(parts) != 3 {
		return Text{}, ErrBadText
	}
	name, chars, check := parts[0], parts[1], parts[2]
	if name != "MS40" || len(chars) != textBodyLen || len(check) != 1 {
		return Text{}, ErrBadText
	}
	profile := ProfileMS40
	var hi uint64 // the first 12 symbols: 60 bits
	for i := 0; i < textBodyLen; i++ {
		d := strings.IndexByte(crockford[:32], chars[i])
		if d < 0 {
			return Text{}, ErrBadText
		}
		if i < textBodyLen-1 {
			hi = hi<<5 | uint64(d)
		} else {
			if d&1 != 0 {
				return Text{}, ErrNoncanonical
			}
			hi = hi<<4 | uint64(d>>1)
		}
	}
	body := hi
	if textCheck(profile, body) != check[0] {
		return Text{}, ErrBadCheck
	}
	mode := byte(body >> 56)
	if err := checkMode(mode); err != nil {
		return Text{}, err
	}
	return Text{profile, mode, uint16(body >> 40), body & MaxCode}, nil
}
