module github.com/lomaster1/wssh/client

go 1.26.0

require (
	github.com/lomaster1/wssh/shared v0.0.0
	golang.org/x/crypto v0.61.0
)

require golang.org/x/sys v0.51.0 // indirect

replace github.com/lomaster1/wssh/shared => ../shared
