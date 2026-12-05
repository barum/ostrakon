// SPDX-License-Identifier: Apache-2.0

// OstrakonSeal v2 DRAFT ops for the Go seal runner (TSEAL-00073, remediation
// V2.6). Consumes ostrakon-seal/conformance/vectors-v2-draft/*.json with the
// same v2_* ops and the same pass/fail rules as the Python runner
// (tools/conformance/python/seal_v2_ops.py). Every handler goes through the
// PUBLIC API of the Go v2 draft port (package sealv2); no private seam is
// reachable from here (byte-exact sealing KATs stay in the unit suites).
//
// Like the v1 seal ops, these records keep their own PASS/FAIL path: the
// runner judges each record itself and run.sh never pipes the output through
// judge.py (TESS-00061 covers OstrakonID/OstrakonHash only).
//
// `--v2-seal <cases.json>` is the sealing side of the cross-port matrix
// (tools/conformance/seal_v2_matrix.py): it seals every v2_seal_open record
// once through the public API and prints `SEALED <name> <envelope hex>`.
package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	sealv2 "github.com/barum/ostrakon/ostrakon-seal/go/v2"
)

type v2KeySpec struct {
	Profile      byte   `json:"profile"`
	SeedHex      string `json:"seed_hex"`
	PublicKeyHex string `json:"public_key_hex"`
}

type v2Segment struct {
	Hex   *string `json:"hex"`
	From  string  `json:"from"`
	Start int     `json:"start"`
	End   int     `json:"end"`
}

type v2Record struct {
	Name                   string          `json:"name"`
	Op                     string          `json:"op"`
	EnvelopeHex            string          `json:"envelope_hex"`
	EnvelopeSegments       []v2Segment     `json:"envelope_segments"`
	Identities             []v2KeySpec     `json:"identities"`
	Recipients             []v2KeySpec     `json:"recipients"`
	NewRecipients          []v2KeySpec     `json:"new_recipients"`
	DroppedIdentities      []v2KeySpec     `json:"dropped_identities"`
	DroppedErrorKind       string          `json:"dropped_error_kind"`
	ExpectedADHex          string          `json:"expected_ad_hex"`
	TrustedSignersHex      []string        `json:"trusted_signers_hex"`
	RequireSigner          bool            `json:"require_signer"`
	RecipientKIDHex        string          `json:"recipient_kid_hex"`
	MaxAnonymousStanzas    *int            `json:"max_anonymous_stanzas"` // absent: nil, the default (TSEAL-00102)
	MaxReleasedBytes       int             `json:"max_released_bytes"`
	ErrorKind              string          `json:"error_kind"`
	Expected               json.RawMessage `json:"expected"`
	Profile                byte            `json:"profile"`
	KeyKind                string          `json:"key_kind"`
	SeedHex                string          `json:"seed_hex"`
	PublicKeyHex           string          `json:"public_key_hex"`
	ExpectedHex            string          `json:"expected_hex"`
	ExpectedPublicKeyHex   string          `json:"expected_public_key_hex"`
	ExpectedKeyIDHex       string          `json:"expected_key_id_hex"`
	MessageHex             string          `json:"message_hex"`
	ADHex                  string          `json:"ad_hex"`
	ADZeroLength           *int            `json:"ad_zero_length"`
	TsMs                   uint64          `json:"ts_ms"`
	Pad                    bool            `json:"pad"`
	Anonymous              bool            `json:"anonymous"`
	SignerSeedHex          string          `json:"signer_seed_hex"`
	SignerRecipientKIDsHex *[]string       `json:"signer_recipient_kids_hex"`
	Length                 uint64          `json:"length"`
	Epoch                  json.RawMessage `json:"epoch"` // epoch-bundle inputs, v2_epoch.go
	Range                  json.RawMessage `json:"range"` // random-access inputs, v2_range.go
}

// v2ErrorKind maps the v2 error classes to the draft vectors' error_kind enum.
func v2ErrorKind(err error) string {
	switch {
	case errors.Is(err, sealv2.ErrInvalidFormat):
		return "INVALID_FORMAT"
	case errors.Is(err, sealv2.ErrBadKey):
		return "BAD_KEY"
	case errors.Is(err, sealv2.ErrNoMatchingRecipient):
		return "NO_MATCHING_RECIPIENT"
	case errors.Is(err, sealv2.ErrCustody):
		return "CUSTODY_ERROR"
	case errors.Is(err, sealv2.ErrDecrypt):
		return "DECRYPT_FAILED"
	case errors.Is(err, sealv2.ErrSigner):
		return "SIGNER_ERROR"
	}
	return "UNEXPECTED(" + err.Error() + ")"
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("bad hex in vector: %v", err))
	}
	return b
}

func v2Identities(specs []v2KeySpec) ([]*sealv2.Identity, error) {
	out := make([]*sealv2.Identity, 0, len(specs))
	for _, s := range specs {
		id, err := sealv2.NewIdentityFromSeed(s.Profile, mustHex(s.SeedHex))
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func v2Recipient(profile byte, pkHex string) (*sealv2.RecipientPublicKey, error) {
	return sealv2.ParseRecipientPublicKey(profile, mustHex(pkHex))
}

func v2Recipients(specs []v2KeySpec) ([]*sealv2.RecipientPublicKey, error) {
	out := make([]*sealv2.RecipientPublicKey, 0, len(specs))
	for _, s := range specs {
		r, err := v2Recipient(s.Profile, s.PublicKeyHex)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func v2OpenOptions(r *v2Record) (*sealv2.OpenOptions, error) {
	o := &sealv2.OpenOptions{RequireSigner: r.RequireSigner, MaxAnonymousStanzas: r.MaxAnonymousStanzas}
	for _, p := range r.TrustedSignersHex {
		k, err := sealv2.ParseSignerPublicKey(mustHex(p))
		if err != nil {
			return nil, err
		}
		o.TrustedSigners = append(o.TrustedSigners, k)
	}
	if r.RecipientKIDHex != "" {
		o.RecipientKID = mustHex(r.RecipientKIDHex)
	}
	return o, nil
}

// v2Diff compares got against every key of want (a JSON object), by
// canonical JSON encoding, like seal_v2_ops._diff.
func v2Diff(got map[string]any, want json.RawMessage) string {
	var w map[string]json.RawMessage
	if err := json.Unmarshal(want, &w); err != nil {
		return "expected is not an object: " + err.Error()
	}
	keys := make([]string, 0, len(w))
	for k := range w {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var diffs []string
	for _, k := range keys {
		var wc bytes.Buffer
		if err := json.Compact(&wc, w[k]); err != nil {
			return err.Error()
		}
		g, _ := json.Marshal(got[k])
		if !bytes.Equal(g, wc.Bytes()) {
			diffs = append(diffs, fmt.Sprintf("%s: got=%.64s want=%.64s", k, g, wc.String()))
		}
	}
	return strings.Join(diffs, "; ")
}

func sha512Hex(b []byte) string {
	s := sha512.Sum512(b)
	return hex.EncodeToString(s[:])
}

func plaintextMatches(pt []byte, want json.RawMessage) bool {
	var w struct {
		PlaintextHex    *string `json:"plaintext_hex"`
		PlaintextSHA512 string  `json:"plaintext_sha512"`
	}
	if json.Unmarshal(want, &w) != nil {
		return false
	}
	if w.PlaintextHex != nil {
		return hex.EncodeToString(pt) == *w.PlaintextHex
	}
	return sha512Hex(pt) == w.PlaintextSHA512
}

func openResultFields(res *sealv2.OpenResult, pt []byte) map[string]any {
	var signerKID any
	if res.SignerKID != nil {
		signerKID = hex.EncodeToString(res.SignerKID)
	}
	return map[string]any{
		"plaintext_hex": hex.EncodeToString(pt), "plaintext_sha512": sha512Hex(pt),
		"profile": res.Profile, "flags": res.Flags, "ts_ms": res.TimestampMS,
		"nrecip": res.NRecip, "recipient_kid_hex": hex.EncodeToString(res.RecipientKID),
		"message_length": res.MessageLength, "signer": res.Signer.String(),
		"signer_kid_hex": signerKID,
	}
}

func v2Open(r *v2Record) (string, string) {
	env := mustHex(r.EnvelopeHex)
	ad := mustHex(r.ExpectedADHex)
	ids, err := v2Identities(r.Identities)
	if err != nil {
		return statusFail, "identity: " + err.Error()
	}
	opts, err := v2OpenOptions(r)
	if err != nil {
		return statusFail, "options: " + err.Error()
	}
	var out bytes.Buffer
	res, err := sealv2.OpenStream(&out, bytes.NewReader(env), ids, ad, opts)
	if err != nil {
		return statusFail, "OpenStream: " + v2ErrorKind(err)
	}
	if d := v2Diff(openResultFields(res, out.Bytes()), r.Expected); d != "" {
		return statusFail, d
	}
	// The one-shot wrapper must agree.
	pt, res2, err := sealv2.Open(env, ids, ad, opts)
	if err != nil || !bytes.Equal(pt, out.Bytes()) || !reflect.DeepEqual(res, res2) {
		return statusFail, "Open disagrees with OpenStream"
	}
	return statusPass, ""
}

func v2OpenShouldFail(r *v2Record) (string, string) {
	env := mustHex(r.EnvelopeHex)
	ad := mustHex(r.ExpectedADHex)
	ids, err := v2Identities(r.Identities)
	if err != nil {
		return statusFail, "identity: " + err.Error()
	}
	opts, err := v2OpenOptions(r)
	if err != nil {
		return statusFail, "options: " + err.Error()
	}
	var out bytes.Buffer
	if _, err := sealv2.OpenStream(&out, bytes.NewReader(env), ids, ad, opts); err == nil {
		return statusFail, fmt.Sprintf("expected %s, opened %d bytes", r.ErrorKind, out.Len())
	} else if got := v2ErrorKind(err); got != r.ErrorKind {
		return statusFail, fmt.Sprintf("got=%s want=%s", got, r.ErrorKind)
	}
	if out.Len() > r.MaxReleasedBytes {
		return statusFail, fmt.Sprintf("released %d bytes before failing, max %d", out.Len(), r.MaxReleasedBytes)
	}
	pt, _, err := sealv2.Open(env, ids, ad, opts)
	if err == nil || pt != nil {
		return statusFail, "Open returned plaintext"
	}
	if got := v2ErrorKind(err); got != r.ErrorKind {
		return statusFail, fmt.Sprintf("Open got=%s want=%s", got, r.ErrorKind)
	}
	return statusPass, ""
}

func v2Inspect(r *v2Record) (string, string) {
	recips, err := v2Recipients(r.Recipients)
	if err != nil {
		return statusFail, "recipient: " + err.Error()
	}
	i, err := sealv2.Inspect(mustHex(r.EnvelopeHex), recips...)
	if err != nil {
		return statusFail, "Inspect: " + v2ErrorKind(err)
	}
	tags := make([]string, 0, len(i.Tags))
	for _, t := range i.Tags {
		tags = append(tags, hex.EncodeToString(t))
	}
	matching := make([][]int, 0, len(i.MatchingStanzas))
	for _, m := range i.MatchingStanzas {
		if m == nil {
			m = []int{}
		}
		matching = append(matching, m)
	}
	got := map[string]any{
		"ts_ms": i.TimestampMS, "profile": i.Profile, "flags": i.Flags, "signed": i.Signed,
		"anonymous": i.Anonymous, "padded": i.Padded, "nrecip": i.NRecip, "tags_hex": tags,
		"ad_hex": hex.EncodeToString(i.AD), "header_length": i.HeaderLength,
		"payload_length": i.PayloadLength, "matching_stanzas": matching,
	}
	if d := v2Diff(got, r.Expected); d != "" {
		return statusFail, d
	}
	return statusPass, ""
}

func v2WantKind(r *v2Record, err error, verb string) (string, string) {
	if err == nil {
		return statusFail, fmt.Sprintf("expected %s, %s", r.ErrorKind, verb)
	}
	if got := v2ErrorKind(err); got != r.ErrorKind {
		return statusFail, fmt.Sprintf("got=%s want=%s", got, r.ErrorKind)
	}
	return statusPass, ""
}

func v2InspectShouldFail(r *v2Record) (string, string) {
	_, err := sealv2.Inspect(mustHex(r.EnvelopeHex))
	return v2WantKind(r, err, "parsed")
}

// v2Rewrap re-wraps through RewrapStream with the record's anonymous bound
// (absent: nil, the default).
func v2Rewrap(r *v2Record, env []byte, opener []*sealv2.Identity, pubs []*sealv2.RecipientPublicKey) ([]byte, error) {
	var out bytes.Buffer
	if err := sealv2.RewrapStream(&out, bytes.NewReader(env), opener, pubs, r.MaxAnonymousStanzas); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func v2RewrapThenOpen(r *v2Record) (string, string) {
	env := mustHex(r.EnvelopeHex)
	ad := mustHex(r.ExpectedADHex)
	var exp struct {
		NRecip int     `json:"nrecip"`
		Signer *string `json:"signer"`
	}
	if err := json.Unmarshal(r.Expected, &exp); err != nil {
		return statusFail, "expected: " + err.Error()
	}
	opener, err := v2Identities(r.Identities)
	if err != nil {
		return statusFail, "identity: " + err.Error()
	}
	newIDs, err := v2Identities(r.NewRecipients)
	if err != nil {
		return statusFail, "new recipient: " + err.Error()
	}
	pubs := make([]*sealv2.RecipientPublicKey, 0, len(newIDs))
	for _, id := range newIDs {
		pubs = append(pubs, id.PublicKey())
	}
	wrapped, err := v2Rewrap(r, env, opener, pubs)
	if err != nil {
		return statusFail, "Rewrap: " + v2ErrorKind(err)
	}
	hOld, err1 := sealv2.Inspect(env)
	hNew, err2 := sealv2.Inspect(wrapped)
	if err1 != nil || err2 != nil {
		return statusFail, "Inspect failed"
	}
	if !bytes.Equal(env[hOld.HeaderLength:], wrapped[hNew.HeaderLength:]) {
		return statusFail, "payload bytes changed by rewrap"
	}
	if !bytes.Equal(env[:sealv2.PrefixLen], wrapped[:sealv2.PrefixLen]) {
		return statusFail, "FIXED prefix changed by rewrap"
	}
	if hNew.NRecip != exp.NRecip || hNew.Anonymous != hOld.Anonymous {
		return statusFail, fmt.Sprintf("nrecip=%d anonymous=%v", hNew.NRecip, hNew.Anonymous)
	}
	opts, err := v2OpenOptions(r)
	if err != nil {
		return statusFail, "options: " + err.Error()
	}
	for i, id := range newIDs {
		pt, res, err := sealv2.Open(wrapped, []*sealv2.Identity{id}, ad, opts)
		if err != nil {
			return statusFail, fmt.Sprintf("new recipient %d failed: %s", i, v2ErrorKind(err))
		}
		if !plaintextMatches(pt, r.Expected) {
			return statusFail, fmt.Sprintf("new recipient %d: plaintext differs", i)
		}
		if exp.Signer != nil && res.Signer.String() != *exp.Signer {
			return statusFail, fmt.Sprintf("new recipient %d: signer=%s want=%s", i, res.Signer, *exp.Signer)
		}
	}
	dropped, err := v2Identities(r.DroppedIdentities)
	if err != nil {
		return statusFail, "dropped identity: " + err.Error()
	}
	for i, id := range dropped {
		_, _, err := sealv2.Open(wrapped, []*sealv2.Identity{id}, ad, nil)
		if err == nil {
			return statusFail, fmt.Sprintf("dropped identity %d still opens", i)
		}
		if got := v2ErrorKind(err); got != r.DroppedErrorKind {
			return statusFail, fmt.Sprintf("dropped identity %d: got=%s want=%s", i, got, r.DroppedErrorKind)
		}
	}
	return statusPass, ""
}

func v2RewrapShouldFail(r *v2Record) (string, string) {
	opener, err := v2Identities(r.Identities)
	if err == nil {
		var pubs []*sealv2.RecipientPublicKey
		if pubs, err = v2Recipients(r.NewRecipients); err == nil {
			_, err = v2Rewrap(r, mustHex(r.EnvelopeHex), opener, pubs)
		}
	}
	return v2WantKind(r, err, "re-wrapped")
}

// v2SealArgs mirrors seal_v2_ops._seal_args.
func v2SealArgs(r *v2Record) ([]*sealv2.RecipientPublicKey, *sealv2.SealOptions, error) {
	recips, err := v2Recipients(r.Recipients)
	if err != nil {
		return nil, nil, err
	}
	ts := r.TsMs
	o := &sealv2.SealOptions{TimestampMS: &ts, Pad: r.Pad, Anonymous: r.Anonymous}
	if r.SignerSeedHex != "" {
		if o.Signer, err = sealv2.NewSignerKeyFromSeed(mustHex(r.SignerSeedHex)); err != nil {
			return nil, nil, err
		}
	}
	if r.SignerRecipientKIDsHex != nil {
		kids := [][]byte{}
		for _, k := range *r.SignerRecipientKIDsHex {
			kids = append(kids, mustHex(k))
		}
		o.SignerRecipientKIDs = kids
	}
	return recips, o, nil
}

func v2SealOpen(r *v2Record) (string, string) {
	m := mustHex(r.MessageHex)
	ad := mustHex(r.ADHex)
	var exp struct {
		Flags          uint16  `json:"flags"`
		NRecip         int     `json:"nrecip"`
		Signer         string  `json:"signer"`
		EnvelopeLength *uint64 `json:"envelope_length"`
	}
	if err := json.Unmarshal(r.Expected, &exp); err != nil {
		return statusFail, "expected: " + err.Error()
	}
	recips, opts, err := v2SealArgs(r)
	if err != nil {
		return statusFail, "seal arguments: " + v2ErrorKind(err)
	}
	var envs [2][]byte
	for k := range envs {
		if envs[k], err = sealv2.Seal(m, r.Profile, recips, ad, opts); err != nil {
			return statusFail, "Seal: " + v2ErrorKind(err)
		}
	}
	if bytes.Equal(envs[0], envs[1]) {
		return statusFail, "two seals produced identical envelopes"
	}
	ids, err := v2Identities(r.Identities)
	if err != nil {
		return statusFail, "identity: " + err.Error()
	}
	var trusted []*sealv2.SignerPublicKey
	if opts.Signer != nil {
		trusted = []*sealv2.SignerPublicKey{opts.Signer.PublicKey()}
	}
	for _, env := range envs {
		i, err := sealv2.Inspect(env, recips...)
		if err != nil {
			return statusFail, "Inspect: " + v2ErrorKind(err)
		}
		if i.Profile != r.Profile || i.Flags != exp.Flags || i.NRecip != exp.NRecip ||
			i.TimestampMS != r.TsMs || !bytes.Equal(i.AD, ad) {
			return statusFail, fmt.Sprintf("header fields (%d, %d, %d, %d)", i.Profile, i.Flags, i.NRecip, i.TimestampMS)
		}
		if !i.Anonymous {
			var all []int
			for _, ms := range i.MatchingStanzas {
				all = append(all, ms...)
			}
			slices.Sort(all)
			want := make([]int, i.NRecip)
			for k := range want {
				want[k] = k
			}
			if !slices.Equal(all, want) {
				return statusFail, fmt.Sprintf("stanza tags do not match the recipients: %v", i.MatchingStanzas)
			}
		}
		if exp.EnvelopeLength != nil && uint64(len(env)) != *exp.EnvelopeLength {
			return statusFail, fmt.Sprintf("length %d want %d", len(env), *exp.EnvelopeLength)
		}
		for _, id := range ids {
			pt, res, err := sealv2.Open(env, []*sealv2.Identity{id}, ad, &sealv2.OpenOptions{TrustedSigners: trusted})
			if err != nil {
				return statusFail, "open failed: " + v2ErrorKind(err)
			}
			if !bytes.Equal(pt, m) || res.Signer.String() != exp.Signer {
				return statusFail, fmt.Sprintf("open: plaintext or signer (%s) differs", res.Signer)
			}
		}
	}
	return statusPass, ""
}

func v2SealShouldFail(r *v2Record) (string, string) {
	ad := mustHex(r.ADHex)
	if r.ADZeroLength != nil {
		ad = make([]byte, *r.ADZeroLength)
	}
	recips, opts, err := v2SealArgs(r)
	if err == nil {
		_, err = sealv2.Seal([]byte("m"), r.Profile, recips, ad, opts)
	}
	return v2WantKind(r, err, "sealed")
}

func v2KeyID(r *v2Record) (string, string) {
	data := mustHex(r.PublicKeyHex)
	var kid []byte
	if r.KeyKind == "signer" {
		k, err := sealv2.ParseSignerPublicKey(data)
		if err != nil {
			return statusFail, "raised " + v2ErrorKind(err)
		}
		kid = k.KeyID()
	} else {
		k, err := sealv2.ParseRecipientPublicKey(r.Profile, data)
		if err != nil {
			return statusFail, "raised " + v2ErrorKind(err)
		}
		kid = k.KeyID()
	}
	if got := hex.EncodeToString(kid); got != r.ExpectedHex {
		return statusFail, fmt.Sprintf("got=%s want=%s", got, r.ExpectedHex)
	}
	return statusPass, ""
}

func v2IdentityFromSeed(r *v2Record) (string, string) {
	id, err := sealv2.NewIdentityFromSeed(r.Profile, mustHex(r.SeedHex))
	if err != nil {
		return statusFail, "raised " + v2ErrorKind(err)
	}
	if hex.EncodeToString(id.PublicKey().Bytes()) != r.ExpectedPublicKeyHex {
		return statusFail, "public key differs"
	}
	return statusPass, ""
}

func v2IdentityShouldFail(r *v2Record) (string, string) {
	_, err := sealv2.NewIdentityFromSeed(r.Profile, mustHex(r.SeedHex))
	return v2WantKind(r, err, "imported")
}

func v2SignerFromSeed(r *v2Record) (string, string) {
	s, err := sealv2.NewSignerKeyFromSeed(mustHex(r.SeedHex))
	if err != nil {
		return statusFail, "raised " + v2ErrorKind(err)
	}
	if hex.EncodeToString(s.PublicKey().Bytes()) != r.ExpectedPublicKeyHex {
		return statusFail, "public key differs"
	}
	if hex.EncodeToString(s.PublicKey().KeyID()) != r.ExpectedKeyIDHex {
		return statusFail, "key id differs"
	}
	return statusPass, ""
}

func v2RecipientKey(r *v2Record) (string, string) {
	k, err := v2Recipient(r.Profile, r.PublicKeyHex)
	if err != nil {
		return statusFail, "raised " + v2ErrorKind(err)
	}
	if got := hex.EncodeToString(k.KeyID()); got != r.ExpectedKeyIDHex {
		return statusFail, fmt.Sprintf("key id got=%s want=%s", got, r.ExpectedKeyIDHex)
	}
	return statusPass, ""
}

func v2RecipientKeyShouldFail(r *v2Record) (string, string) {
	_, err := v2Recipient(r.Profile, r.PublicKeyHex)
	return v2WantKind(r, err, "imported")
}

func v2Padme(r *v2Record) (string, string) {
	var want uint64
	if err := json.Unmarshal(r.Expected, &want); err != nil {
		return statusFail, "expected: " + err.Error()
	}
	got, err := sealv2.Padme(r.Length)
	if err != nil {
		return statusFail, "Padme: " + v2ErrorKind(err)
	}
	if got != want {
		return statusFail, fmt.Sprintf("got=%d want=%d", got, want)
	}
	return statusPass, ""
}

var v2Dispatch = map[string]func(*v2Record) (string, string){
	"v2_open":                      v2Open,
	"v2_open_should_fail":          v2OpenShouldFail,
	"v2_inspect":                   v2Inspect,
	"v2_inspect_should_fail":       v2InspectShouldFail,
	"v2_rewrap_then_open":          v2RewrapThenOpen,
	"v2_rewrap_should_fail":        v2RewrapShouldFail,
	"v2_seal_open":                 v2SealOpen,
	"v2_seal_should_fail":          v2SealShouldFail,
	"v2_key_id":                    v2KeyID,
	"v2_identity_from_seed":        v2IdentityFromSeed,
	"v2_identity_should_fail":      v2IdentityShouldFail,
	"v2_signer_from_seed":          v2SignerFromSeed,
	"v2_recipient_key":             v2RecipientKey,
	"v2_recipient_key_should_fail": v2RecipientKeyShouldFail,
	"v2_padme":                     v2Padme,
}

// isV2File reports whether a vector file carries v2 draft records.
func isV2File(raw []byte) bool {
	var heads []struct {
		Op string `json:"op"`
	}
	if json.Unmarshal(raw, &heads) != nil {
		return false
	}
	for _, h := range heads {
		if strings.HasPrefix(h.Op, "v2_") {
			return true
		}
	}
	return false
}

func parseV2(raw []byte) ([]*v2Record, error) {
	var recs []*v2Record
	if err := json.Unmarshal(raw, &recs); err != nil {
		return nil, err
	}
	// Records may spell their envelope as slices of other records' envelopes
	// in the same file (TSEAL-00070); resolve against the hex forms only.
	byName := map[string]*v2Record{}
	for _, r := range recs {
		if r.EnvelopeHex != "" {
			byName[r.Name] = r
		}
	}
	for _, r := range recs {
		if r.EnvelopeSegments == nil {
			continue
		}
		var env []byte
		for _, s := range r.EnvelopeSegments {
			if s.Hex != nil {
				env = append(env, mustHex(*s.Hex)...)
				continue
			}
			src, ok := byName[s.From]
			if !ok {
				return nil, fmt.Errorf("%s: segment source %q not found", r.Name, s.From)
			}
			env = append(env, mustHex(src.EnvelopeHex)[s.Start:s.End]...)
		}
		r.EnvelopeHex = hex.EncodeToString(env)
	}
	return recs, nil
}

func runV2File(raw []byte) int {
	recs, err := parseV2(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parse:", err)
		return 2
	}
	fails := 0
	for _, r := range recs {
		if r.Name == "doc" {
			fmt.Printf("SKIP %s (doc pseudo-record)\n", r.Name)
			continue
		}
		h, ok := v2Dispatch[r.Op]
		if !ok {
			fmt.Printf("FAIL %s unknown op %q\n", r.Name, r.Op)
			fails++
			continue
		}
		status, detail := h(r)
		switch status {
		case statusPass:
			fmt.Printf("PASS %s\n", r.Name)
		case statusSkip:
			fmt.Printf("SKIP %s (%s)\n", r.Name, detail)
		default:
			fmt.Printf("FAIL %s %s\n", r.Name, detail)
			fails++
		}
	}
	if fails > 0 {
		return 1
	}
	return 0
}

// runV2SealMatrix is the sealing side of the cross-port matrix: one envelope
// per v2_seal_open record, sealed through the public API.
func runV2SealMatrix(raw []byte) int {
	recs, err := parseV2(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parse:", err)
		return 2
	}
	fails := 0
	for _, r := range recs {
		if r.Op != "v2_seal_open" {
			continue
		}
		recips, opts, err := v2SealArgs(r)
		var env []byte
		if err == nil {
			env, err = sealv2.Seal(mustHex(r.MessageHex), r.Profile, recips, mustHex(r.ADHex), opts)
		}
		if err != nil {
			fmt.Printf("FAIL %s seal: %s\n", r.Name, v2ErrorKind(err))
			fails++
			continue
		}
		fmt.Printf("SEALED %s %s\n", r.Name, hex.EncodeToString(env))
	}
	if fails > 0 {
		return 1
	}
	return 0
}
