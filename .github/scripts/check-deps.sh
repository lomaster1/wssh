#!/usr/bin/env bash
# Fails if the server or shared Go modules gain a dependency outside the
# allowlist (SPEC 11). Adding one needs an explicit decision: edit ALLOWED.
#
# Two checks per module:
#   1. every module in go.mod's require list is allowed;
#   2. every non-std package compiled into the module's packages comes from an
#      allowed module.
set -euo pipefail

# golang.org/x/sys is the only dependency of golang.org/x/crypto (sha3 uses
# x/sys/cpu); it is allowed as part of x/crypto.
ALLOWED=(
	github.com/lomaster1/wssh/shared
	golang.org/x/crypto
	golang.org/x/sys
	github.com/decred/dcrd/dcrec/secp256k1/v4
)

is_allowed() {
	local m=$1 a
	for a in "${ALLOWED[@]}"; do
		[[ $m == "$a" ]] && return 0
	done
	return 1
}

# Modules of all non-std packages compiled into $1, except $1 itself.
compiled_modules() {
	local mod=$1
	(cd "$mod" && go list -deps -f '{{if not .Standard}}{{with .Module}}{{.Path}}{{end}}{{end}}' ./...) |
		sort -u | grep -vx "github.com/lomaster1/wssh/$mod" || true
}

main() {
	cd "$(dirname "$0")/../.."
	local fail=0 mod m
	for mod in shared server; do
		while read -r m; do
			[[ -z $m ]] && continue
			if ! is_allowed "$m"; then
				echo "check-deps: $mod/go.mod requires $m, which is not allowed for $mod (SPEC 11)" >&2
				fail=1
			fi
		done < <(cd "$mod" && go mod edit -json | jq -r '.Require[]?.Path')

		while read -r m; do
			[[ -z $m ]] && continue
			if ! is_allowed "$m"; then
				echo "check-deps: $mod compiles packages from $m, which is not allowed (SPEC 11)" >&2
				fail=1
			fi
		done < <(compiled_modules "$mod")
	done
	if [[ $fail -eq 0 ]]; then
		echo "check-deps: server and shared dependencies are within the allowlist"
	fi
	return "$fail"
}

main "$@"
