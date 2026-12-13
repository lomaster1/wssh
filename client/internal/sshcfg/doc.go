// Package sshcfg resolves the effective destination with `ssh -G`, finds the
// ed25519 host key in known_hosts with `ssh-keygen -F` and computes its
// SHA256 fingerprint (SPEC 6.3). It never trusts ssh-keyscan.
package sshcfg
