// SPDX-License-Identifier: Apache-2.0

// Go conformance runner. Usage: conformance_runner <vectors.json>
//
// Report-only (TESS-00061, remediation T7.1): for every OstrakonID /
// OstrakonHash record the runner hands the input to the library and prints
// what came back, one line per record:
//
//	<name> ok <value>...         the library returned
//	<name> err <CLASS> [detail]  the library refused (closed enum below)
//	<name> unsupported <why>     the runner cannot execute the record
//
// It never compares against the vector: tools/conformance/judge.py owns the
// expected values, the error classes and the verdict. Exit status is 0 once
// the file is read and parsed, 2 on a usage, read or JSON error.
//
//	conformance_runner X.json | python3 tools/conformance/judge.py records X.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	ostrakonhash "github.com/barum/ostrakon/ostrakon-hash/go"
	ostrakonid "github.com/barum/ostrakon/ostrakon-id/go"
)

// Record keeps every key raw, so a missing key is an error rather than a
// zero value (harness-core-12).
type Record map[string]json.RawMessage

// harnessError marks a problem with the vector record itself; it is reported
// as err HARNESS, which is outside the enum, so the judge FAILs the record.
type harnessError struct{ msg string }

func (e harnessError) Error() string { return e.msg }

func harness(format string, a ...any) error { return harnessError{fmt.Sprintf(format, a...)} }

func (r Record) str(key string) (string, error) {
	raw, ok := r[key]
	if !ok {
		return "", harness("no %s", key)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", harness("%s is not a string", key)
	}
	return s, nil
}

func (r Record) hexBytes(key string) ([]byte, error) {
	s, err := r.str(key)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, harness("bad %s: %v", key, err)
	}
	return b, nil
}

func (r Record) ints(key string) (map[string]int64, bool, error) {
	raw, ok := r[key]
	if !ok {
		return nil, false, harness("no %s", key)
	}
	if string(raw) == "null" {
		return nil, true, nil
	}
	var m map[string]int64
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, false, harness("%s is not an object of integers", key)
	}
	return m, false, nil
}

func (r Record) int64(key string) (int64, error) {
	raw, ok := r[key]
	if !ok {
		return 0, harness("no %s", key)
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, harness("%s is not an integer", key)
	}
	return n, nil
}

// fixedLen rejects an encode input of the wrong size: the encoders take a
// fixed-size array, so a short input would otherwise be zero-padded silently.
func fixedLen(b []byte, n int) error {
	if len(b) != n {
		return harness("input is %d bytes, the encoder takes %d", len(b), n)
	}
	return nil
}

// errorClass maps a library error to the closed OstrakonID/OstrakonHash enum
// (judge.py). A port's separate "invalid length" error is an encoding error
// in the Python reference's taxonomy.
func errorClass(err error) string {
	var h harnessError
	switch {
	case errors.As(err, &h):
		return "HARNESS " + h.msg
	case errors.Is(err, ostrakonid.ErrHLCDrift):
		return "HLC_DRIFT"
	case errors.Is(err, ostrakonid.ErrInvalidEncoding), errors.Is(err, ostrakonid.ErrInvalidLength),
		errors.Is(err, ostrakonhash.ErrInvalidEncoding), errors.Is(err, ostrakonhash.ErrInvalidLength):
		return "INVALID_ENCODING"
	case errors.Is(err, ostrakonid.ErrUnknownVariant), errors.Is(err, ostrakonhash.ErrUnknownVariant):
		return "UNKNOWN_VARIANT"
	}
	return "UNMAPPED " + strings.ReplaceAll(err.Error(), "\n", " ")
}

func okBool(b bool) string {
	if b {
		return "ok true"
	}
	return "ok false"
}

func reportDecode(r Record) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	d, err := ostrakonid.Decode(b)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("ok %d %d %d %s", d.Variant, d.TimestampMS, d.Counter, hex.EncodeToString(d.Random[:])), nil
}

func reportEncodeID(r Record, enc func([ostrakonid.SizeBytes]byte) string) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	if err := fixedLen(b, ostrakonid.SizeBytes); err != nil {
		return "", err
	}
	var arr [ostrakonid.SizeBytes]byte
	copy(arr[:], b)
	return "ok " + enc(arr), nil
}

func reportDecodeIDText(r Record, dec func(string) ([ostrakonid.SizeBytes]byte, error)) (string, error) {
	s, err := r.str("input_str")
	if err != nil {
		return "", err
	}
	arr, err := dec(s)
	if err != nil {
		return "", err
	}
	return "ok " + hex.EncodeToString(arr[:]), nil
}

// reportReject hands a reject record to the one entry point its input_kind
// names; a text decoder is never chained into Decode (harness-core-7).
func reportReject(r Record, decode func([]byte) error, b64, b32 func(string) ([]byte, error)) (string, error) {
	kind, err := r.str("input_kind")
	if err != nil {
		return "", err
	}
	switch kind {
	case "binary_hex":
		b, err := r.hexBytes("input_hex")
		if err != nil {
			return "", err
		}
		if err := decode(b); err != nil {
			return "", err
		}
		return "ok accepted", nil
	case "b64", "crockford":
		s, err := r.str("input_str")
		if err != nil {
			return "", err
		}
		dec := b64
		if kind == "crockford" {
			dec = b32
		}
		out, err := dec(s)
		if err != nil {
			return "", err
		}
		return "ok " + hex.EncodeToString(out), nil
	}
	return "", harness("unknown input_kind %q", kind)
}

func reportValidateInvalid(r Record) (string, error) {
	return reportReject(r,
		func(b []byte) error { _, err := ostrakonid.Decode(b); return err },
		func(s string) ([]byte, error) { a, err := ostrakonid.DecodeBase64URL(s); return a[:], err },
		func(s string) ([]byte, error) { a, err := ostrakonid.DecodeCrockford(s); return a[:], err })
}

func reportHashValidateInvalid(r Record) (string, error) {
	return reportReject(r,
		func(b []byte) error { _, err := ostrakonhash.Decode(b); return err },
		func(s string) ([]byte, error) { a, err := ostrakonhash.DecodeBase64URL(s); return a[:], err },
		func(s string) ([]byte, error) { a, err := ostrakonhash.DecodeCrockford(s); return a[:], err })
}

func reportValidateMinTimestamp(r Record) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	return okBool(ostrakonid.ValidateMinTimestamp(b)), nil
}

// reportHLC drives an HLC generator through one (state, clock, observation)
// step and reports the generated ID; the judge checks variant 0x02, l and c,
// or the HLC_DRIFT refusal.
func reportHLC(r Record) (string, error) {
	start, _, err := r.ints("start")
	if err != nil {
		return "", err
	}
	lOld, ok1 := start["l_old"]
	cOld, ok2 := start["c_old"]
	if !ok1 || !ok2 {
		return "", harness("start needs l_old and c_old")
	}
	pt, err := r.int64("physical_time_ms")
	if err != nil {
		return "", err
	}
	observe, isNull, err := r.ints("observe")
	if err != nil {
		return "", err
	}
	// SetHLCStateForTesting and SetNowMSForTesting exist only with
	// -tags ostrakon_testhooks (TESS-00062, TESS-00070);
	// tools/conformance/run.sh builds this runner with it.
	g := &ostrakonid.HLCGenerator{}
	g.SetHLCStateForTesting(lOld, uint16(cOld))

	restore := ostrakonid.SetNowMSForTesting(func() int64 { return pt })
	defer ostrakonid.SetNowMSForTesting(restore)

	var out [ostrakonid.SizeBytes]byte
	if isNull {
		out, err = g.New(nil)
	} else {
		lMsg, ok1 := observe["l_msg"]
		cMsgRaw, ok2 := observe["c_msg"]
		if !ok1 || !ok2 {
			return "", harness("observe needs l_msg and c_msg")
		}
		cMsg := uint16(cMsgRaw)
		var peer [ostrakonid.SizeBytes]byte
		for i := 0; i < 6; i++ {
			peer[i] = byte(lMsg >> (40 - 8*i))
		}
		peer[6] = ostrakonid.VariantHLC
		peer[7] = byte(cMsg >> 8)
		peer[8] = byte(cMsg)
		out, err = g.New(&peer)
	}
	if err != nil {
		return "", err
	}
	return "ok " + hex.EncodeToString(out[:]), nil
}

func reportHashOnly(r Record) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	tail := ostrakonhash.HashOnly(b)
	return "ok " + hex.EncodeToString(tail[:]), nil
}

func reportHashDecode(r Record) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	d, err := ostrakonhash.Decode(b)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("ok %d %d %d %s", d.Variant, d.TimestampMS, d.Counter, hex.EncodeToString(d.Tail[:])), nil
}

func reportHashEncode(r Record, enc func([ostrakonhash.SizeBytes]byte) string) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	if err := fixedLen(b, ostrakonhash.SizeBytes); err != nil {
		return "", err
	}
	var arr [ostrakonhash.SizeBytes]byte
	copy(arr[:], b)
	return "ok " + enc(arr), nil
}

func reportHashDecodeText(r Record, dec func(string) ([ostrakonhash.SizeBytes]byte, error)) (string, error) {
	s, err := r.str("input_str")
	if err != nil {
		return "", err
	}
	arr, err := dec(s)
	if err != nil {
		return "", err
	}
	return "ok " + hex.EncodeToString(arr[:]), nil
}

func reportHashVerify(r Record) (string, error) {
	b, err := r.hexBytes("input_hex")
	if err != nil {
		return "", err
	}
	content, err := r.hexBytes("content_hex")
	if err != nil {
		return "", err
	}
	return okBool(ostrakonhash.Verify(b, content)), nil
}

var ops = map[string]func(Record) (string, error){
	"decode":                        reportDecode,
	"encode_b64":                    func(r Record) (string, error) { return reportEncodeID(r, ostrakonid.EncodeBase64URL) },
	"decode_b64":                    func(r Record) (string, error) { return reportDecodeIDText(r, ostrakonid.DecodeBase64URL) },
	"encode_crockford":              func(r Record) (string, error) { return reportEncodeID(r, ostrakonid.EncodeCrockford) },
	"decode_crockford":              func(r Record) (string, error) { return reportDecodeIDText(r, ostrakonid.DecodeCrockford) },
	"validate_invalid":              reportValidateInvalid,
	"hlc_overflow":                  reportHLC,
	"validate_min_timestamp":        reportValidateMinTimestamp,
	"tessera_hash_hash_only":        reportHashOnly,
	"tessera_hash_decode":           reportHashDecode,
	"tessera_hash_encode_b64":       func(r Record) (string, error) { return reportHashEncode(r, ostrakonhash.EncodeBase64URL) },
	"tessera_hash_decode_b64":       func(r Record) (string, error) { return reportHashDecodeText(r, ostrakonhash.DecodeBase64URL) },
	"tessera_hash_encode_crockford": func(r Record) (string, error) { return reportHashEncode(r, ostrakonhash.EncodeCrockford) },
	"tessera_hash_decode_crockford": func(r Record) (string, error) { return reportHashDecodeText(r, ostrakonhash.DecodeCrockford) },
	"tessera_hash_validate_invalid": reportHashValidateInvalid,
	"tessera_hash_verify":           reportHashVerify,
}

func report(r Record) string {
	name, _ := r.str("name")
	if name == "doc" {
		return "unsupported doc pseudo-record"
	}
	op, err := r.str("op")
	if err != nil {
		return "unsupported no op field"
	}
	fn, ok := ops[op]
	if !ok {
		return fmt.Sprintf("unsupported unknown op %q", op)
	}
	out, err := fn(r)
	if err != nil {
		return "err " + errorClass(err)
	}
	return out
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: conformance_runner <vectors.json>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var records []Record
	if err := json.Unmarshal(data, &records); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for _, r := range records {
		name, err := r.str("name")
		if err != nil || name == "" {
			name = "?"
		}
		fmt.Printf("%s %s\n", name, report(r))
	}
}
