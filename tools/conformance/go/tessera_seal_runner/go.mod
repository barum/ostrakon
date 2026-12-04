module tesseraseal_runner

go 1.27.4

require (
	github.com/barum/tessera/tessera-seal/go v0.0.0
	golang.org/x/crypto v0.59.0
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/barum/tessera/tessera-seal/go => ../../../../tessera-seal/go
