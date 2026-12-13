#!/usr/bin/env bash
# Builds the release pam_wssh.so in Docker against Ubuntu 22.04 (glibc 2.35,
# SPEC 5.3), so the module loads on Ubuntu 22.04+ and Debian 12+.
#
#   server/pam/build-release.sh OUT_DIR [amd64] [arm64]   (default: both)
#
# Writes OUT_DIR/pam_wssh-linux-<arch>.so.
set -euo pipefail

readonly MAX_GLIBC=2.35

build_arch() {
	local arch=$1 here=$2 out=$3 target="" sub=""
	if [[ $arch == arm64 ]]; then
		target=aarch64-unknown-linux-gnu
		sub=$target/
	fi
	docker build -q -t "wssh-pam-build-$arch" -f "$here/docker/Dockerfile.$arch" "$here/docker" >/dev/null
	docker run --rm -v "$here:/src" -v wssh-pam-cargo-registry:/root/.cargo/registry \
		-e CARGO_TARGET_DIR="/src/target/docker-$arch" "wssh-pam-build-$arch" \
		sh -ec "cargo build --release --locked ${target:+--target $target}
			so=/src/target/docker-$arch/${sub}release/libpam_wssh.so
			objdump=objdump; [ -n '$target' ] && objdump=aarch64-linux-gnu-objdump
			need=\$(\$objdump -T \"\$so\" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
			echo \"pam_wssh linux/$arch needs glibc \$need\"
			[ \"\$(printf '%s\n' \"\$need\" $MAX_GLIBC | sort -V | tail -1)\" = $MAX_GLIBC ] || { echo \"needs glibc newer than $MAX_GLIBC\" >&2; exit 1; }"
	install -m 0644 "$here/target/docker-$arch/${sub}release/libpam_wssh.so" "$out/pam_wssh-linux-$arch.so"
}

main() {
	if [[ $# -lt 1 ]]; then
		echo "usage: $0 OUT_DIR [amd64] [arm64]" >&2
		exit 2
	fi
	local out here arch
	mkdir -p "$1"
	out=$(cd "$1" && pwd)
	here=$(cd "$(dirname "$0")" && pwd)
	shift
	local -a arches=("$@")
	if ((${#arches[@]} == 0)); then arches=(amd64 arm64); fi
	for arch in "${arches[@]}"; do
		case $arch in amd64 | arm64) ;; *) echo "unknown arch $arch" >&2 && exit 2 ;; esac
		build_arch "$arch" "$here" "$out"
	done
}

main "$@"
