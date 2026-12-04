module conformance_runner

go 1.27.4

require (
	github.com/barum/ostrakon/ostrakon-hash/go v0.0.0
	github.com/barum/ostrakon/ostrakon-id/go v0.0.0
)

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace (
	github.com/barum/ostrakon/ostrakon-hash/go => ../../../ostrakon-hash/go
	github.com/barum/ostrakon/ostrakon-id/go => ../../../ostrakon-id/go
)
