//go:build ostrakon_testhooks

package ostrakonid

// SetNowMSForTesting overrides the clock source and returns the previous one
// so the caller can restore it. The cross-language conformance runner uses it
// to pin the physical clock for the HLC drift and overflow records.
//
// Test hook, not part of the production API (TESS-00062): this file is
// compiled only with -tags ostrakon_testhooks, so a normal build of the
// package has no exported way to change the clock.
func SetNowMSForTesting(fn func() int64) func() int64 {
	return setNowMSForTesting(fn)
}
