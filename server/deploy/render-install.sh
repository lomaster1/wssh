#!/usr/bin/env bash
# Renders the release install.sh: embeds the version, the SHA-256 of every
# server binary found in DIST_DIR and wssh-tmpfiles.conf (SPEC 8.2.1).
#
#   render-install.sh VERSION DIST_DIR OUT
#
# A binary missing from DIST_DIR (pam_wssh before stage 1b) gets an empty sum,
# and the installer refuses to install it.
set -euo pipefail

main() {
	if [[ $# -ne 3 ]]; then
		echo "usage: $0 VERSION DIST_DIR OUT" >&2
		exit 2
	fi
	local version=$1 dist=$2 out=$3
	local here
	here=$(cd "$(dirname "$0")" && pwd)

	if [[ ! $version =~ ^[A-Za-z0-9._+-]+$ ]]; then
		echo "render-install: bad version '$version'" >&2
		exit 1
	fi

	local -a sed_args=(-e "s|@WSSH_VERSION@|${version}|")
	local name arch file sum
	for name in wallet_verify pam_wssh; do
		for arch in amd64 arm64; do
			case $name in
			wallet_verify) file="$dist/wallet-verify-linux-$arch" ;;
			pam_wssh) file="$dist/pam_wssh-linux-$arch.so" ;;
			esac
			sum=""
			if [[ -f $file ]]; then
				sum=$(sha256sum "$file" | cut -d' ' -f1)
			fi
			sed_args+=(-e "s|@SHA256_${name}_${arch}@|${sum}|")
		done
	done

	local tmp
	tmp=$(mktemp)
	# Replace the marker line with the tmpfiles snippet, then the placeholders.
	awk -v snippet="$here/wssh-tmpfiles.conf" '
		$0 == "# @WSSH_TMPFILES_CONF@" { while ((getline line < snippet) > 0) print line; next }
		{ print }
	' "$here/install.sh" | sed "${sed_args[@]}" >"$tmp"

	if grep -Eq '@(WSSH_|SHA256_)[A-Za-z0-9_]*@' "$tmp"; then
		echo "render-install: unreplaced placeholder in output" >&2
		grep -En '@(WSSH_|SHA256_)[A-Za-z0-9_]*@' "$tmp" >&2
		rm -f "$tmp"
		exit 1
	fi
	bash -n "$tmp"
	install -m 0755 "$tmp" "$out"
	rm -f "$tmp"
}

main "$@"
