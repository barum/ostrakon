// SPDX-License-Identifier: Apache-2.0

// OstrakonSeal v2 DRAFT epoch-bundle ops for the Go seal runner (SPEC-v2.md
// 13; TSEAL-00078, remediation V2.8). Same records and pass/fail rules as
// tools/conformance/python/seal_v2_epoch_ops.py, through the PUBLIC API of
// package sealv2 (EpochRecipient, ParseEpochBundle,
// NewEpochIdentityFromSeed, Open, Rewrap). Epoch-specific inputs sit under
// each record's "epoch" object.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

	sealv2 "github.com/barum/ostrakon/ostrakon-seal/go/v2"
)

type v2EpochInputs struct {
	BundleHex   string     `json:"bundle_hex"`
	PinnedHex   []string   `json:"pinned_hex"`
	Now         uint64     `json:"now"`
	MaxLifetime uint64     `json:"max_lifetime"`
	MinSeq      uint64     `json:"min_seq"`
	PreviousHex *string    `json:"previous_bundle_hex"` // absent: no previous bundle (TSEAL-00102)
	SeedHex     string     `json:"seed_hex"`
	Archive     *v2KeySpec `json:"archive"`
}

func init() {
	v2Dispatch["v2_epoch_recipient"] = v2EpochRecipient
	v2Dispatch["v2_epoch_recipient_should_fail"] = v2EpochRecipientShouldFail
	v2Dispatch["v2_epoch_identity_should_fail"] = v2EpochIdentityShouldFail
	v2Dispatch["v2_epoch_open"] = v2EpochOpen
	v2Dispatch["v2_epoch_open_should_fail"] = v2EpochOpenShouldFail
	v2Dispatch["v2_epoch_rewrap_then_open"] = v2EpochRewrapThenOpen
}

func v2EpochIn(r *v2Record) (*v2EpochInputs, []*sealv2.SignerPublicKey, error) {
	var ep v2EpochInputs
	if err := json.Unmarshal(r.Epoch, &ep); err != nil {
		return nil, nil, fmt.Errorf("epoch inputs: %w", err)
	}
	var pins []*sealv2.SignerPublicKey
	for _, p := range ep.PinnedHex {
		k, err := sealv2.ParseSignerPublicKey(mustHex(p))
		if err != nil {
			return nil, nil, err
		}
		pins = append(pins, k)
	}
	return &ep, pins, nil
}

func v2EpochRecipientCall(r *v2Record) (*sealv2.RecipientPublicKey, *v2EpochInputs, error) {
	ep, pins, err := v2EpochIn(r)
	if err != nil {
		return nil, nil, err
	}
	now := ep.Now
	pol := &sealv2.EpochPolicy{Pinned: pins, NowUnix: &now, MaxLifetime: ep.MaxLifetime, MinSeq: ep.MinSeq}
	if ep.PreviousHex != nil {
		pol.Previous = mustHex(*ep.PreviousHex)
	}
	rk, err := sealv2.EpochRecipient(mustHex(ep.BundleHex), r.Profile, pol)
	return rk, ep, err
}

func v2EpochIdentity(r *v2Record) (*v2EpochInputs, *sealv2.Identity, error) {
	ep, pins, err := v2EpochIn(r)
	if err != nil {
		return nil, nil, err
	}
	id, err := sealv2.NewEpochIdentityFromSeed(mustHex(ep.SeedHex), mustHex(ep.BundleHex), pins)
	return ep, id, err
}

func v2EpochRecipient(r *v2Record) (string, string) {
	rk, ep, err := v2EpochRecipientCall(r)
	if err != nil {
		return statusFail, "epoch recipient: " + v2ErrorKind(err)
	}
	b, err := sealv2.ParseEpochBundle(mustHex(ep.BundleHex))
	if err != nil {
		return statusFail, "parse: " + v2ErrorKind(err)
	}
	got := map[string]any{
		"identity_kid_hex": hex.EncodeToString(rk.EpochIdentityKID()), "not_before": b.NotBefore,
		"not_after": b.NotAfter, "seq": b.Seq, "epoch_public_key_hex": hex.EncodeToString(rk.Bytes()),
		"epoch_key_id_hex": hex.EncodeToString(rk.KeyID()),
	}
	if d := v2Diff(got, r.Expected); d != "" {
		return statusFail, d
	}
	return statusPass, ""
}

func v2EpochRecipientShouldFail(r *v2Record) (string, string) {
	_, _, err := v2EpochRecipientCall(r)
	return v2WantKind(r, err, "accepted")
}

func v2EpochIdentityShouldFail(r *v2Record) (string, string) {
	_, _, err := v2EpochIdentity(r)
	return v2WantKind(r, err, "imported")
}

func v2EpochOpenCall(r *v2Record) ([]byte, *sealv2.OpenResult, error) {
	_, id, err := v2EpochIdentity(r)
	if err != nil {
		return nil, nil, err
	}
	opts, err := v2OpenOptions(r)
	if err != nil {
		return nil, nil, err
	}
	return sealv2.Open(mustHex(r.EnvelopeHex), []*sealv2.Identity{id}, mustHex(r.ExpectedADHex), opts)
}

func v2EpochOpen(r *v2Record) (string, string) {
	pt, res, err := v2EpochOpenCall(r)
	if err != nil {
		return statusFail, "open: " + v2ErrorKind(err)
	}
	if !plaintextMatches(pt, r.Expected) {
		return statusFail, "plaintext differs"
	}
	got := map[string]any{
		"recipient_kid_hex": hex.EncodeToString(res.RecipientKID), "signer": res.Signer.String(),
		"message_length": res.MessageLength, "plaintext_hex": hex.EncodeToString(pt), "plaintext_sha512": sha512Hex(pt),
	}
	if d := v2Diff(got, r.Expected); d != "" {
		return statusFail, d
	}
	return statusPass, ""
}

func v2EpochOpenShouldFail(r *v2Record) (string, string) {
	_, _, err := v2EpochOpenCall(r)
	return v2WantKind(r, err, "opened")
}

func v2EpochRewrapThenOpen(r *v2Record) (string, string) {
	var exp struct {
		ArchiveRecipientKIDHex string `json:"archive_recipient_kid_hex"`
		Signer                 string `json:"signer"`
		WithoutRecordErrorKind string `json:"without_record_error_kind"`
	}
	if err := json.Unmarshal(r.Expected, &exp); err != nil {
		return statusFail, "expected: " + err.Error()
	}
	ep, id, err := v2EpochIdentity(r)
	if err != nil {
		return statusFail, "epoch identity: " + v2ErrorKind(err)
	}
	if ep.Archive == nil {
		return statusFail, "no archive identity"
	}
	archive, err := v2Identities([]v2KeySpec{*ep.Archive})
	if err != nil {
		return statusFail, "archive identity: " + v2ErrorKind(err)
	}
	env := mustHex(r.EnvelopeHex)
	arch, err := sealv2.Rewrap(env, []*sealv2.Identity{id}, []*sealv2.RecipientPublicKey{archive[0].PublicKey()})
	if err != nil {
		return statusFail, "rewrap: " + v2ErrorKind(err)
	}
	record := id.RecipientKID()
	if hex.EncodeToString(record) != exp.ArchiveRecipientKIDHex {
		return statusFail, "archive record kid differs"
	}
	opts, err := v2OpenOptions(r)
	if err != nil {
		return statusFail, "options: " + v2ErrorKind(err)
	}
	ad := mustHex(r.ExpectedADHex)
	withRecord := *opts
	withRecord.RecipientKID = record
	withRecord.RequireSigner = true
	pt, res, err := sealv2.Open(arch, archive, ad, &withRecord)
	if err != nil {
		return statusFail, "archive open: " + v2ErrorKind(err)
	}
	if !plaintextMatches(pt, r.Expected) || res.Signer.String() != exp.Signer {
		return statusFail, "archive open: plaintext or signer differs"
	}
	hOld, err1 := sealv2.Inspect(env)
	hNew, err2 := sealv2.Inspect(arch)
	if err1 != nil || err2 != nil || !bytes.Equal(env[hOld.HeaderLength:], arch[hNew.HeaderLength:]) {
		return statusFail, "payload bytes changed by rewrap"
	}
	if _, _, err := sealv2.Open(arch, archive, ad, opts); err == nil || v2ErrorKind(err) != exp.WithoutRecordErrorKind {
		return statusFail, fmt.Sprintf("without record: got=%v want=%s", err, exp.WithoutRecordErrorKind)
	}
	return statusPass, ""
}
