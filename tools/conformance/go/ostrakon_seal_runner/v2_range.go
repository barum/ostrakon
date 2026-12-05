// SPDX-License-Identifier: Apache-2.0

// OstrakonSeal v2 DRAFT random-access ops for the Go seal runner (SPEC-v2.md
// 11, "Random access"; TSEAL-00099). Same records and pass/fail rules as
// tools/conformance/python/seal_v2_range_ops.py, through the PUBLIC API of
// package sealv2 (OpenRandomAccess, RandomAccessReader). Range inputs sit
// under each record's "range" object.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	sealv2 "github.com/barum/ostrakon/ostrakon-seal/go/v2"
)

type v2Read struct {
	Offset int64 `json:"offset"`
	Length int   `json:"length"`
}

type v2RangeInputs struct {
	Reads    []json.RawMessage `json:"reads"`
	FailRead *v2Read           `json:"fail_read"`
}

func init() {
	v2Dispatch["v2_open_range"] = v2OpenRange
	v2Dispatch["v2_open_range_should_fail"] = v2OpenRangeShouldFail
}

func v2OpenRA(r *v2Record) (*sealv2.RandomAccessReader, error) {
	ids, err := v2Identities(r.Identities)
	if err != nil {
		return nil, err
	}
	env := mustHex(r.EnvelopeHex)
	return sealv2.OpenRandomAccess(bytes.NewReader(env), int64(len(env)), ids, mustHex(r.ExpectedADHex),
		&sealv2.RandomAccessOptions{MaxAnonymousStanzas: r.MaxAnonymousStanzas})
}

// v2ReadAt is ReadAt with the clamping the vectors expect: io.EOF at the end
// of the message is not an error.
func v2ReadAt(ra *sealv2.RandomAccessReader, off int64, n int) ([]byte, error) {
	buf := make([]byte, n)
	k, err := ra.ReadAt(buf, off)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return buf[:k], err
}

func v2RangeReads(ra *sealv2.RandomAccessReader, in *v2RangeInputs) string {
	for _, raw := range in.Reads {
		var rd v2Read
		if err := json.Unmarshal(raw, &rd); err != nil {
			return "read spec: " + err.Error()
		}
		got, err := v2ReadAt(ra, rd.Offset, rd.Length)
		if err != nil {
			return fmt.Sprintf("read %d+%d: %s", rd.Offset, rd.Length, v2ErrorKind(err))
		}
		if !plaintextMatches(got, raw) {
			return fmt.Sprintf("read %d+%d: plaintext differs (%d bytes)", rd.Offset, rd.Length, len(got))
		}
	}
	return ""
}

func v2RangeIn(r *v2Record) (*v2RangeInputs, error) {
	var in v2RangeInputs
	if len(r.Range) == 0 {
		return &in, nil
	}
	return &in, json.Unmarshal(r.Range, &in)
}

func v2OpenRange(r *v2Record) (string, string) {
	in, err := v2RangeIn(r)
	if err != nil {
		return statusFail, "range: " + err.Error()
	}
	ra, err := v2OpenRA(r)
	if err != nil {
		return statusFail, "OpenRandomAccess: " + v2ErrorKind(err)
	}
	defer ra.Close()
	got := map[string]any{
		"message_length": ra.MessageLength(), "signed": ra.Signed(), "profile": ra.Profile(),
		"flags": ra.Flags(), "nrecip": ra.NRecip(), "recipient_kid_hex": hex.EncodeToString(ra.RecipientKID()),
	}
	if d := v2Diff(got, r.Expected); d != "" {
		return statusFail, d
	}
	if d := v2RangeReads(ra, in); d != "" {
		return statusFail, d
	}
	return statusPass, ""
}

func v2OpenRangeShouldFail(r *v2Record) (string, string) {
	in, err := v2RangeIn(r)
	if err != nil {
		return statusFail, "range: " + err.Error()
	}
	ra, err := v2OpenRA(r)
	if in.FailRead == nil {
		return v2WantKind(r, err, "opened")
	}
	if err != nil {
		return statusFail, "OpenRandomAccess: " + v2ErrorKind(err)
	}
	defer ra.Close()
	if d := v2RangeReads(ra, in); d != "" {
		return statusFail, d
	}
	_, err = v2ReadAt(ra, in.FailRead.Offset, in.FailRead.Length)
	if st, d := v2WantKind(r, err, "read succeeded"); st != statusPass {
		return st, d
	}
	if _, err := v2ReadAt(ra, 0, 1); !errors.Is(err, sealv2.ErrDecrypt) {
		return statusFail, "reader not spent after a failed read"
	}
	return statusPass, ""
}
