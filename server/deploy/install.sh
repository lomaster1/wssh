#!/usr/bin/env bash
# wssh server installer: install, add an address, uninstall (SPEC 8).
#
#   curl -fsSL https://github.com/lomaster1/wssh/releases/download/vX.Y.Z/install.sh | sudo bash -s -- [options]
#
# Every statement lives inside a function and the last line is `main "$@"`,
# so a download cut short by a network error executes nothing.
#
# The release build (server/deploy/render-install.sh) fills in the version,
# the SHA-256 of every binary and the tmpfiles.d snippet below. An unrendered
# copy from the source tree has placeholders and must be given --binary-dir.

# Stage 0 skeleton: the constants below are used from stage 1a on.
# shellcheck disable=SC2034

set -euo pipefail

# --- filled in at release time -------------------------------------------------
WSSH_VERSION="@WSSH_VERSION@"
EXPECTED_SHA256_wallet_verify_amd64="@SHA256_wallet_verify_amd64@"
EXPECTED_SHA256_wallet_verify_arm64="@SHA256_wallet_verify_arm64@"
EXPECTED_SHA256_pam_wssh_amd64="@SHA256_pam_wssh_amd64@"
EXPECTED_SHA256_pam_wssh_arm64="@SHA256_pam_wssh_arm64@"

tmpfiles_conf() {
	cat <<'WSSH_TMPFILES_EOF'
# @WSSH_TMPFILES_CONF@
WSSH_TMPFILES_EOF
}
# -------------------------------------------------------------------------------

readonly DEFAULT_BASE_URL="https://github.com/lomaster1/wssh/releases/download"
readonly VERIFIER_PATH="/usr/local/sbin/wallet-verify"
readonly CONFIG_PATH="/etc/wssh/wssh.conf"
readonly TMPFILES_PATH="/etc/tmpfiles.d/wssh.conf"
readonly PAM_SSHD="/etc/pam.d/sshd"
readonly SSHD_CONFIG="/etc/ssh/sshd_config"
readonly SSHD_DROPIN="/etc/ssh/sshd_config.d/10-wssh.conf"

log() { printf 'wssh-install: %s\n' "$*" >&2; }
die() {
	log "error: $*"
	exit 1
}
not_implemented() { die "$1 is not implemented yet (stage 1a)"; }

usage() {
	cat <<'EOF'
usage: install.sh [options]
  --auth 2fa|wallet|either     login scheme (default 2fa)
  --flow client|server         who composes the signed message
  --breakglass-user NAME       emergency user, SSH key only
  --no-breakglass              explicitly run without an emergency user
  --force-weak                 allow --auth wallet --flow client
  --server-name NAME           extra server name (repeatable)
  --user NAME --address ADDR   allowlist entry (repeatable)
  --add-address NAME ADDR      only add an address, change nothing else
  --max-skew N, --challenge-ttl N
  --base-url URL               download binaries from URL
  --binary-dir PATH            take binaries from PATH, no download
  --uninstall                  remove the server part
  --yes                        do not ask for confirmation
EOF
}

# Option parsing and validation (SPEC 8.2).
parse_args() { not_implemented "option parsing"; }

# Root, Debian/Ubuntu, sshd present, sshd_config.d included (SPEC 8.3 step 1).
check_system() { not_implemented "check_system"; }

# uname -m -> amd64|arm64.
detect_arch() { not_implemented "detect_arch"; }

# Ask through /dev/tty unless --yes (SPEC 8.2.1).
confirm() { not_implemented "confirm"; }

# Download (or copy from --binary-dir) and check against the embedded sums.
fetch_binaries() { not_implemented "fetch_binaries"; }
verify_sha256() { not_implemented "verify_sha256"; }

# SPEC 8.3 steps 3-12.
install_binaries() { not_implemented "install_binaries"; }
write_config() { not_implemented "write_config"; }
write_tmpfiles() { not_implemented "write_tmpfiles"; }
check_time_sync() { not_implemented "check_time_sync"; }
backup_files() { not_implemented "backup_files"; }
patch_pam() { not_implemented "patch_pam"; }
write_sshd_dropin() { not_implemented "write_sshd_dropin"; }
setup_breakglass() { not_implemented "setup_breakglass"; }
add_addresses() { not_implemented "add_addresses"; }
validate_and_reload() { not_implemented "validate_and_reload"; }

# SPEC 8.5.
uninstall() { not_implemented "uninstall"; }

main() {
	case "${1:-}" in
	--help | -h)
		usage
		return 0
		;;
	--version)
		printf 'wssh install.sh %s\n' "$WSSH_VERSION"
		return 0
		;;
	esac
	log "wssh install.sh $WSSH_VERSION"
	parse_args "$@"
}

main "$@"
