// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

import "errors"

// MarkError is every SPEC v0.2 §10 failure. Its message is the code and nothing more specific, so
// an error never reveals which check failed beyond the code. The thirteen values are the exported
// Err* variables; compare with errors.Is or ==.
type MarkError struct {
	code string
}

// Error returns the SPEC §10 code, e.g. "BAD_COUNT".
func (e *MarkError) Error() string { return e.code }

// Code returns the SPEC §10 code, e.g. "BAD_COUNT".
func (e *MarkError) Code() string { return e.code }

// The 13 errors of SPEC v0.2 §10, in SPEC order.
var (
	ErrShortKey       = &MarkError{"SHORT_KEY"}
	ErrIndexRange     = &MarkError{"INDEX_RANGE"}
	ErrCodeRange      = &MarkError{"CODE_RANGE"}
	ErrInvalidLen     = &MarkError{"INVALID_LEN"}
	ErrUnknownVariant = &MarkError{"UNKNOWN_VARIANT"}
	ErrUnknownProfile = &MarkError{"UNKNOWN_PROFILE"}
	ErrUnknownMode    = &MarkError{"UNKNOWN_MODE"}
	ErrUnknownEpoch   = &MarkError{"UNKNOWN_EPOCH"}
	ErrNoncanonical   = &MarkError{"NONCANONICAL"}
	ErrBadText        = &MarkError{"BAD_TEXT"}
	ErrBadCheck       = &MarkError{"BAD_CHECK"}
	ErrBadObservation = &MarkError{"BAD_OBSERVATION"}
	ErrBadCount       = &MarkError{"BAD_COUNT"}
)

// AllErrors lists the 13 SPEC §10 errors in SPEC order. It is a fresh slice on every call.
func AllErrors() []*MarkError {
	return []*MarkError{
		ErrShortKey, ErrIndexRange, ErrCodeRange, ErrInvalidLen, ErrUnknownVariant,
		ErrUnknownProfile, ErrUnknownMode, ErrUnknownEpoch, ErrNoncanonical, ErrBadText,
		ErrBadCheck, ErrBadObservation, ErrBadCount,
	}
}

// ErrFF1KeyLen is returned by NewFF1 for a key that is not 32 bytes (AES-256). It has no SPEC §10
// code (the Python reference raises ValueError) and is not a *MarkError.
var ErrFF1KeyLen = errors.New("ostrakonmark: FF1 key must be 32 bytes (AES-256)")

// CodeOf returns the SPEC §10 code of err, or "" when err is not a *MarkError.
func CodeOf(err error) string {
	var me *MarkError
	if errors.As(err, &me) {
		return me.code
	}
	return ""
}
