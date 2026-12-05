module ostrakonseal_runner

go 1.27.4

require github.com/barum/ostrakon/ostrakon-seal/go v0.0.0

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/barum/ostrakon/ostrakon-seal/go => ../../../../ostrakon-seal/go
