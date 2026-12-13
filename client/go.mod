module github.com/lomaster1/wssh/client

go 1.26.0

require (
	github.com/coder/websocket v1.8.14
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1
	github.com/lomaster1/wssh/shared v0.0.0
	github.com/mdp/qrterminal/v3 v3.2.1
	golang.org/x/crypto v0.61.0
)

require (
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/term v0.49.0 // indirect
	rsc.io/qr v0.2.0 // indirect
)

replace github.com/lomaster1/wssh/shared => ../shared
