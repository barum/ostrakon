// SPDX-License-Identifier: Apache-2.0
//
// TESS-00091 claim validation, Go leg. Not part of any project's normative surface. Uses only the
// repository's own Go ports, the Go standard library and golang.org/x/crypto (already pinned by
// ostrakon-hash/go and ostrakon-seal/go): no new module.
module github.com/barum/ostrakon/tools/claims/go

go 1.27.5

require (
	github.com/barum/ostrakon/ostrakon-hash/go v0.0.0
	github.com/barum/ostrakon/ostrakon-id/go v0.0.0
	github.com/barum/ostrakon/ostrakon-mark/go v0.0.0
	github.com/barum/ostrakon/ostrakon-seal/go v0.0.0
	golang.org/x/crypto v0.59.0
)

require golang.org/x/sys v0.50.0 // indirect

replace (
	github.com/barum/ostrakon/ostrakon-hash/go => ../../../ostrakon-hash/go
	github.com/barum/ostrakon/ostrakon-id/go => ../../../ostrakon-id/go
	github.com/barum/ostrakon/ostrakon-mark/go => ../../../ostrakon-mark/go
	github.com/barum/ostrakon/ostrakon-seal/go => ../../../ostrakon-seal/go
)
