// SPDX-License-Identifier: Apache-2.0

// ostrakon_mark_runner — OstrakonMark conformance runner for the Go port (TMARK-00017,
// remediation T4.10).
//
// Usage: ostrakon_mark_runner ostrakon-mark/conformance/vectors/<file>.json
//
// Reports only (judge protocol, TESS-00061): one `<name> ok <values>`, `<name> err <CODE>` or
// `<name> unsupported <why>` line per record. run.sh pipes the output through
// `judge.py mark-records`, which owns the expected values and the closed SPEC §10 enum; the value
// format per op and the shared context (asset key derived from the sibling context.json, the
// invalid.json defaults MS40 / MODE 0x01 / epoch 1) are specified in
// tools/conformance/mark_judge.py. The runner hands every input to the library and reports what
// came back; it never compares against the vector.
//
// Inputs the Go API cannot represent (a segment of 2^64 for the uint64 segment type) are reported
// `unsupported`; expected.json allow-lists them by name, so a new unrepresentable record turns the
// harness red. A variant of -1 is representable (Observation.Variant is an int) and reaches the
// library.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	ostrakonmark "github.com/barum/ostrakon/ostrakon-mark/go"
)

type record map[string]any

// outcome is why a record produced no ok line.
type outcome struct {
	kind string // "err", "unsupported", "harness", "unmapped"
	msg  string
}

func (o *outcome) Error() string { return o.kind + " " + o.msg }

func harness(format string, a ...any) error {
	return &outcome{"harness", fmt.Sprintf(format, a...)}
}

func unsupported(format string, a ...any) error {
	return &outcome{"unsupported", fmt.Sprintf(format, a...)}
}

func (r record) field(k string) (any, error) {
	v, ok := r[k]
	if !ok {
		return nil, harness("vector record has no %s", k)
	}
	return v, nil
}

func (r record) str(k string) (string, error) {
	v, err := r.field(k)
	if err != nil {
		return "", err
	}
	s, ok := v.(string)
	if !ok {
		return "", harness("%s is not a string", k)
	}
	return s, nil
}

func (r record) hex(k string) ([]byte, error) {
	s, err := r.str(k)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, harness("%s is not hex", k)
	}
	return b, nil
}

// integer parses a JSON number or a decimal string (values that can exceed 2^53) as an exact
// decimal; ok = false when it is neither.
func integer(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			return "", false
		}
		return s, true
	case string:
		if x == "" {
			return "", false
		}
		for i, c := range x {
			if !(c >= '0' && c <= '9') && !(i == 0 && c == '-') {
				return "", false
			}
		}
		return x, true
	}
	return "", false
}

// unsigned returns v as a uint64 no larger than max; unsupported when it is outside [0, max].
func unsigned(what string, v any, max uint64) (uint64, error) {
	s, ok := integer(v)
	if !ok {
		return 0, harness("%s is not an integer", what)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > max {
		return 0, unsupported("%s %s is outside the Go type", what, s)
	}
	return n, nil
}

func (r record) u64(k string) (uint64, error) {
	v, err := r.field(k)
	if err != nil {
		return 0, err
	}
	return unsigned(k, v, math.MaxUint64)
}

func (r record) byteOr(k string, def byte) (byte, error) {
	v, ok := r[k]
	if !ok {
		return def, nil
	}
	n, err := unsigned(k, v, math.MaxUint8)
	return byte(n), err
}

type ctx struct {
	key, assetID, tenant, assetHash []byte
}

func loadContext(vector string) (*ctx, error) {
	recs, err := readRecords(filepath.Join(filepath.Dir(vector), "context.json"))
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if r["name"] != "asset_key" {
			continue
		}
		c := &ctx{}
		master, err := r.hex("master_key_hex")
		if err != nil {
			return nil, err
		}
		tenant, err := r.str("tenant")
		if err != nil {
			return nil, err
		}
		c.tenant = []byte(tenant)
		if c.assetID, err = r.hex("asset_id_hex"); err != nil {
			return nil, err
		}
		if c.assetHash, err = r.hex("asset_hash_hex"); err != nil {
			return nil, err
		}
		if c.key, err = ostrakonmark.DeriveAssetKey(master, c.tenant, c.assetID, c.assetHash); err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, fmt.Errorf("context.json has no asset_key record")
}

func readRecords(path string) ([]record, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var recs []record
	if err := dec.Decode(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func b(flag bool) string {
	if flag {
		return "true"
	}
	return "false"
}

func f64(x float64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], math.Float64bits(x))
	return hex.EncodeToString(buf[:])
}

func digits(s string) ([]uint32, error) {
	out := make([]uint32, len(s))
	for i := range s {
		d, err := strconv.ParseUint(s[i:i+1], 36, 32)
		if err != nil {
			return nil, harness("numeral %q is not base 36", s[i:i+1])
		}
		out[i] = uint32(d)
	}
	return out, nil
}

func undigits(d []uint32) string {
	var sb strings.Builder
	for _, x := range d {
		sb.WriteString(strconv.FormatUint(uint64(x), 36))
	}
	return sb.String()
}

func (c *ctx) mark(r record) (*ostrakonmark.Mark, error) {
	key := c.key
	if _, ok := r["asset_key_hex"]; ok {
		var err error
		if key, err = r.hex("asset_key_hex"); err != nil {
			return nil, err
		}
	}
	profile, err := r.byteOr("profile", ostrakonmark.ProfileMS40)
	if err != nil {
		return nil, err
	}
	mode, err := r.byteOr("mode", ostrakonmark.ModeKMAC)
	if err != nil {
		return nil, err
	}
	epoch := uint64(1)
	if v, ok := r["epoch"]; ok {
		if epoch, err = unsigned("epoch", v, math.MaxUint16); err != nil {
			return nil, err
		}
	}
	return ostrakonmark.New(key, profile, mode, uint16(epoch))
}

func observations(r record) ([]ostrakonmark.Observation, error) {
	v, err := r.field("observations")
	if err != nil {
		return nil, err
	}
	list, ok := v.([]any)
	if !ok {
		return nil, harness("observations is not a list")
	}
	out := make([]ostrakonmark.Observation, 0, len(list))
	for _, o := range list {
		pair, ok := o.([]any)
		if !ok || len(pair) != 2 {
			return nil, harness("observation is not a pair")
		}
		s, err := unsigned("segment", pair[0], math.MaxUint64)
		if err != nil {
			return nil, err
		}
		vs, ok := integer(pair[1])
		if !ok {
			return nil, harness("variant is not an integer")
		}
		variant, err := strconv.Atoi(vs)
		if err != nil {
			return nil, unsupported("variant %s is outside the Go type", vs)
		}
		out = append(out, ostrakonmark.Observation{Segment: s, Variant: variant})
	}
	return out, nil
}

func uints(r record, k string) ([]uint64, error) {
	v, err := r.field(k)
	if err != nil {
		return nil, err
	}
	list, ok := v.([]any)
	if !ok {
		return nil, harness("%s is not a list", k)
	}
	out := make([]uint64, 0, len(list))
	for _, x := range list {
		n, err := unsigned(k, x, math.MaxUint64)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func run(r record, c *ctx) ([]string, error) {
	op, err := r.str("op")
	if err != nil {
		return nil, err
	}
	switch op {
	case "derive_asset_key":
		// invalid.json records carry only master_key_hex; the rest comes from context.json.
		tenant, aid, ahash := c.tenant, c.assetID, c.assetHash
		if _, ok := r["tenant"]; ok {
			t, err := r.str("tenant")
			if err != nil {
				return nil, err
			}
			tenant = []byte(t)
		}
		if _, ok := r["asset_id_hex"]; ok {
			if aid, err = r.hex("asset_id_hex"); err != nil {
				return nil, err
			}
		}
		if _, ok := r["asset_hash_hex"]; ok {
			if ahash, err = r.hex("asset_hash_hex"); err != nil {
				return nil, err
			}
		}
		master, err := r.hex("master_key_hex")
		if err != nil {
			return nil, err
		}
		k, err := ostrakonmark.DeriveAssetKey(master, tenant, aid, ahash)
		if err != nil {
			return nil, err
		}
		tag := ostrakonmark.AssetTag(aid)
		return []string{hex.EncodeToString(k), hex.EncodeToString(tag[:])}, nil
	case "subkeys":
		p, err := r.byteOr("profile", 0)
		if err != nil {
			return nil, err
		}
		m, err := r.byteOr("mode", 0)
		if err != nil {
			return nil, err
		}
		ev, err := r.field("epoch")
		if err != nil {
			return nil, err
		}
		e, err := unsigned("epoch", ev, math.MaxUint16)
		if err != nil {
			return nil, err
		}
		cx, err := ostrakonmark.Context(p, m, uint16(e))
		if err != nil {
			return nil, err
		}
		out := []string{hex.EncodeToString(cx[:])}
		for _, l := range []string{"prp", "ff1", "pattern", "bind"} {
			out = append(out, hex.EncodeToString(ostrakonmark.Subkey(c.key, []byte(l), cx)))
		}
		return out, nil
	case "kmac256":
		key, err := r.hex("key_hex")
		if err != nil {
			return nil, err
		}
		data, err := r.hex("data_hex")
		if err != nil {
			return nil, err
		}
		n, err := r.u64("out_len")
		if err != nil {
			return nil, err
		}
		cu, err := r.str("custom")
		if err != nil {
			return nil, err
		}
		return []string{hex.EncodeToString(ostrakonmark.KMAC256(key, data, int(n), []byte(cu)))}, nil
	case "allocate":
		m, err := c.mark(r)
		if err != nil {
			return nil, err
		}
		index, err := r.u64("index")
		if err != nil {
			return nil, err
		}
		code, err := m.Allocate(index)
		if err != nil {
			return nil, err
		}
		back, err := m.IndexOf(code)
		if err != nil {
			return nil, err
		}
		p, md, ep := m.Profile(), m.Mode(), m.Epoch()
		raw, err := ostrakonmark.EncodeRecord(c.assetID, p, md, ep, code)
		if err != nil {
			return nil, err
		}
		d, err := ostrakonmark.DecodeRecord(raw[:])
		if err != nil {
			return nil, err
		}
		b64, err := ostrakonmark.RecordToBase64URL(raw[:])
		if err != nil {
			return nil, err
		}
		b32, err := ostrakonmark.RecordToCrockford(raw[:])
		if err != nil {
			return nil, err
		}
		from64, err := ostrakonmark.RecordFromBase64URL(b64)
		if err != nil {
			return nil, err
		}
		from32, err := ostrakonmark.RecordFromCrockford(b32)
		if err != nil {
			return nil, err
		}
		text, err := ostrakonmark.ToText(p, md, ep, code)
		if err != nil {
			return nil, err
		}
		tx, err := ostrakonmark.FromText(text)
		if err != nil {
			return nil, err
		}
		sid, err := r.hex("session_id_hex")
		if err != nil {
			return nil, err
		}
		tag, err := m.Binding(code, sid)
		if err != nil {
			return nil, err
		}
		bad := append([]byte{}, tag...)
		bad[len(bad)-1] ^= 1
		okGood, err := m.VerifyBinding(code, sid, tag)
		if err != nil {
			return nil, err
		}
		okBad, err := m.VerifyBinding(code, sid, bad)
		if err != nil {
			return nil, err
		}
		m2, code2, err := ostrakonmark.MarkForRecord(raw[:], map[uint16][]byte{ep: c.key})
		if err != nil {
			return nil, err
		}
		idx2, err := m2.IndexOf(code2)
		if err != nil {
			return nil, err
		}
		return []string{
			strconv.FormatUint(code, 10), strconv.FormatUint(back, 10), hex.EncodeToString(raw[:]),
			fmt.Sprintf("%s:%d:%d:%d:%d", hex.EncodeToString(d.ATag[:]), d.Profile, d.Mode, d.Epoch, d.Code),
			b64, b32, hex.EncodeToString(from64), hex.EncodeToString(from32), text,
			fmt.Sprintf("%d:%d:%d:%d", tx.Profile, tx.Mode, tx.Epoch, tx.Code),
			hex.EncodeToString(tag), b(okGood), b(okBad), fmt.Sprintf("%d:%d", code2, idx2),
		}, nil
	case "pattern":
		m, err := c.mark(r)
		if err != nil {
			return nil, err
		}
		code, err := r.u64("code")
		if err != nil {
			return nil, err
		}
		start, err := r.u64("start")
		if err != nil {
			return nil, err
		}
		count, err := r.u64("count")
		if err != nil {
			return nil, err
		}
		bits, err := m.Pattern(code, start, count)
		if err != nil {
			return nil, err
		}
		var all, each strings.Builder
		for i, x := range bits {
			all.WriteByte(byte('0' + x))
			v, err := m.PatternBit(code, start+uint64(i))
			if err != nil {
				return nil, err
			}
			each.WriteByte(byte('0' + v))
		}
		return []string{all.String(), each.String()}, nil
	case "score":
		obs, err := observations(r)
		if err != nil {
			return nil, err
		}
		cands, err := uints(r, "candidates")
		if err != nil {
			return nil, err
		}
		n, err := r.u64("n_total")
		if err != nil {
			return nil, err
		}
		m, err := c.mark(r)
		if err != nil {
			return nil, err
		}
		scores, err := m.Score(obs, cands, n)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(scores))
		for _, sc := range scores {
			f, err := ostrakonmark.FalseMatchFraction(n, sc.LCov, sc.Agreements)
			if err != nil {
				return nil, err
			}
			out = append(out, fmt.Sprintf("%d:%d:%d:%s/%s:%s:%s", sc.Code, sc.Agreements, sc.LCov,
				f.Num(), f.Denom(), b(sc.Accusable), f64(sc.Bound)))
		}
		return out, nil
	case "false_match_probability":
		n, err := r.u64("n_total")
		if err != nil {
			return nil, err
		}
		l, err := r.u64("l_cov")
		if err != nil {
			return nil, err
		}
		j, err := r.u64("agreements")
		if err != nil {
			return nil, err
		}
		p, err := ostrakonmark.FalseMatchProbability(n, l, j)
		if err != nil {
			return nil, err
		}
		f, err := ostrakonmark.FalseMatchFraction(n, l, j)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("%s/%s", f.Num(), f.Denom()), b(ostrakonmark.IsAccusable(f)), f64(p)}, nil
	case "ff1_encrypt", "ff1_decrypt":
		key, err := r.hex("key_hex")
		if err != nil {
			return nil, err
		}
		rv, err := r.field("radix")
		if err != nil {
			return nil, err
		}
		radix, err := unsigned("radix", rv, math.MaxUint32)
		if err != nil {
			return nil, err
		}
		tweak, err := r.hex("tweak_hex")
		if err != nil {
			return nil, err
		}
		in := "input"
		if _, ok := r["plaintext"]; ok {
			in = "plaintext"
		}
		s, err := r.str(in)
		if err != nil {
			return nil, err
		}
		x, err := digits(s)
		if err != nil {
			return nil, err
		}
		f, err := ostrakonmark.NewFF1(key, uint32(radix))
		if err != nil {
			return nil, err
		}
		if op == "ff1_decrypt" {
			pt, err := f.Decrypt(tweak, x)
			if err != nil {
				return nil, err
			}
			return []string{undigits(pt)}, nil
		}
		ct, err := f.Encrypt(tweak, x)
		if err != nil {
			return nil, err
		}
		pt, err := f.Decrypt(tweak, ct)
		if err != nil {
			return nil, err
		}
		return []string{undigits(ct), undigits(pt)}, nil
	case "from_text":
		s, err := r.str("input")
		if err != nil {
			return nil, err
		}
		tx, err := ostrakonmark.FromText(s)
		if err != nil {
			return nil, err
		}
		text, err := ostrakonmark.ToText(tx.Profile, tx.Mode, tx.Epoch, tx.Code)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("%d:%d:%d:%d", tx.Profile, tx.Mode, tx.Epoch, tx.Code), text}, nil
	case "record_from_crockford":
		s, err := r.str("input")
		if err != nil {
			return nil, err
		}
		raw, err := ostrakonmark.RecordFromCrockford(s)
		if err != nil {
			return nil, err
		}
		again, err := ostrakonmark.RecordToCrockford(raw)
		if err != nil {
			return nil, err
		}
		return []string{hex.EncodeToString(raw), again}, nil
	case "record_from_base64url":
		s, err := r.str("input")
		if err != nil {
			return nil, err
		}
		raw, err := ostrakonmark.RecordFromBase64URL(s)
		if err != nil {
			return nil, err
		}
		return []string{hex.EncodeToString(raw)}, nil
	case "decode_record":
		raw, err := r.hex("input_hex")
		if err != nil {
			return nil, err
		}
		d, err := ostrakonmark.DecodeRecord(raw)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("%s:%d:%d:%d:%d", hex.EncodeToString(d.ATag[:]), d.Profile, d.Mode, d.Epoch, d.Code)}, nil
	case "mark_for_record":
		raw, err := r.hex("input_hex")
		if err != nil {
			return nil, err
		}
		held, err := uints(r, "held_epochs")
		if err != nil {
			return nil, err
		}
		keys := map[uint16][]byte{}
		for _, e := range held {
			if e > math.MaxUint16 {
				return nil, unsupported("epoch %d is outside the Go type", e)
			}
			keys[uint16(e)] = c.key
		}
		_, code, err := ostrakonmark.MarkForRecord(raw, keys)
		if err != nil {
			return nil, err
		}
		return []string{strconv.FormatUint(code, 10)}, nil
	case "mark_new":
		if _, err := c.mark(r); err != nil {
			return nil, err
		}
		return []string{"created"}, nil
	case "index_of":
		m, err := c.mark(r)
		if err != nil {
			return nil, err
		}
		code, err := r.u64("code")
		if err != nil {
			return nil, err
		}
		i, err := m.IndexOf(code)
		if err != nil {
			return nil, err
		}
		return []string{strconv.FormatUint(i, 10)}, nil
	case "pattern_bit":
		m, err := c.mark(r)
		if err != nil {
			return nil, err
		}
		code, err := r.u64("code")
		if err != nil {
			return nil, err
		}
		seg, err := r.u64("segment")
		if err != nil {
			return nil, err
		}
		v, err := m.PatternBit(code, seg)
		if err != nil {
			return nil, err
		}
		return []string{strconv.Itoa(v)}, nil
	case "binding":
		m, err := c.mark(r)
		if err != nil {
			return nil, err
		}
		code, err := r.u64("code")
		if err != nil {
			return nil, err
		}
		sid, err := r.hex("session_id_hex")
		if err != nil {
			return nil, err
		}
		tag, err := m.Binding(code, sid)
		if err != nil {
			return nil, err
		}
		return []string{hex.EncodeToString(tag)}, nil
	}
	return nil, &outcome{"unknown", op}
}

func report(name string, values []string, err error) string {
	if err == nil {
		return strings.TrimRight(name+" ok "+strings.Join(values, " "), " ")
	}
	if code := ostrakonmark.CodeOf(err); code != "" {
		return name + " err " + code
	}
	if o, ok := err.(*outcome); ok {
		switch o.kind {
		case "unsupported":
			return name + " unsupported " + o.msg
		case "unknown":
			return name + " unsupported unknown op " + o.msg
		case "harness":
			return name + " err HARNESS " + o.msg
		}
	}
	return name + " err UNMAPPED " + strings.Join(strings.Fields(err.Error()), " ")
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ostrakon_mark_runner <ostrakon-mark vectors .json>")
		os.Exit(2)
	}
	vector := os.Args[1]
	recs, err := readRecords(vector)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ostrakon_mark_runner:", err)
		os.Exit(2)
	}
	c, err := loadContext(vector)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ostrakon_mark_runner:", err)
		os.Exit(2)
	}
	for _, r := range recs {
		name, _ := r["name"].(string)
		if name == "" {
			name = "?"
		}
		values, err := func() (v []string, err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("panic: %v", p)
				}
			}()
			return run(r, c)
		}()
		fmt.Println(report(name, values, err))
	}
}
