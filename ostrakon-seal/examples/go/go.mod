// Example-only module: resolved against the sibling ostrakon-seal and
// ostrakon-id Go modules via the repo-root go.work workspace. Run from the
// repo root:
//     go run ./ostrakon-seal/examples/go
module github.com/barum/ostrakon/ostrakon-seal/examples/go

go 1.27.4

require (
	github.com/barum/ostrakon/ostrakon-id/go v0.0.0
	github.com/barum/ostrakon/ostrakon-seal/go v0.0.0
)
