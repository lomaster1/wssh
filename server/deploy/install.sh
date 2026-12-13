#!/usr/bin/env bash
# wssh server installer: install, add an address, uninstall (SPEC 8).
#
#   curl -fsSL https://github.com/lomaster1/wssh/releases/download/vX.Y.Z/install.sh | sudo bash -s -- [options]
#
# Every statement lives inside a function and the last line is `main "$@"`,
# so a download cut short by a network error executes nothing.
#
# The release build (server/deploy/render-install.sh) fills in the version,
# the release URL, the SHA-256 of every binary and the tmpfiles.d snippet.
# A copy straight from the source tree has placeholders and refuses to
# install binaries.

set -euo pipefail

# --- filled in at release time -------------------------------------------------
WSSH_VERSION="@WSSH_VERSION@"
DEFAULT_BASE_URL="@WSSH_BASE_URL@"
# Read indirectly by expected_sha.
# shellcheck disable=SC2034
{
	EXPECTED_SHA256_wallet_verify_amd64="@SHA256_wallet_verify_amd64@"
	EXPECTED_SHA256_wallet_verify_arm64="@SHA256_wallet_verify_arm64@"
	EXPECTED_SHA256_pam_wssh_amd64="@SHA256_pam_wssh_amd64@"
	EXPECTED_SHA256_pam_wssh_arm64="@SHA256_pam_wssh_arm64@"
}

tmpfiles_conf() {
	cat <<'WSSH_TMPFILES_EOF'
# @WSSH_TMPFILES_CONF@
WSSH_TMPFILES_EOF
}
# -------------------------------------------------------------------------------

readonly VERIFIER_PATH="/usr/local/sbin/wallet-verify"
readonly CONFIG_DIR="/etc/wssh"
readonly CONFIG_PATH="/etc/wssh/wssh.conf"
readonly TMPFILES_PATH="/etc/tmpfiles.d/wssh.conf"
readonly PAM_SSHD="/etc/pam.d/sshd"
readonly SSHD_CONFIG="/etc/ssh/sshd_config"
readonly SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
readonly SSHD_DROPIN="/etc/ssh/sshd_config.d/10-wssh.conf"
readonly HOSTKEY="/etc/ssh/ssh_host_ed25519_key.pub"
readonly BG_BEGIN="# BEGIN wssh breakglass"
readonly BG_END="# END wssh breakglass"
readonly PAM_MARK="  # wssh"
readonly PLACEHOLDER_USER="CHANGE_ME"

readonly USER_RE='^[a-z_][a-z0-9_.-]{0,31}$'
readonly EVM_ADDR_RE='^eip155:0x[0-9a-fA-F]{40}$'
readonly SOLANA_ADDR_RE='^solana:[1-9A-HJ-NP-Za-km-z]{32,44}$'
# near:<account ID> ed25519:<base58 key>, one argument (quote it).
readonly NEAR_ADDR_RE='^near:((([a-z0-9]+[-_])*[a-z0-9]+\.)*([a-z0-9]+[-_])*[a-z0-9]+) ed25519:([1-9A-HJ-NP-Za-km-z]{32,44})$'
readonly BASE58_ALPHABET='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
readonly NAME_RE='^[A-Za-z0-9._-]{1,64}$'

# Options.
MODE="install" # install | add | uninstall
AUTH="2fa"
FLOW="server"
PAM_DIR="" # directory of pam_unix.so, found by find_pam_dir
BREAKGLASS=""
NO_BREAKGLASS=0
FORCE_WEAK=0
BASE_URL=""
BINARY_DIR=""
MAX_SKEW=120
CHALLENGE_TTL=120
YES=0
EXTRA_NAMES=()
ALLOW_USERS=() # parallel arrays: ALLOW_USERS[i] may log in with ALLOW_ADDRS[i]
ALLOW_ADDRS=()

# State.
WORKDIR=""
ARCH=""
BACKUP_TS=""
BACKUPS=() # "original|backup", or "original|" when the original did not exist

log() { printf 'wssh-install: %s\n' "$*" >&2; }
warn() { printf 'wssh-install: WARNING: %s\n' "$*" >&2; }
die() {
	printf 'wssh-install: error: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	if [[ -n $WORKDIR && -d $WORKDIR ]]; then
		rm -rf "$WORKDIR"
	fi
}

usage() {
	cat <<'EOF'
usage: install.sh [options]

Install:
  --auth 2fa|wallet|either     login scheme (default 2fa: SSH key and wallet)
  --flow server|client         who writes the signed message (default server: a random
                               challenge; client: the client, weaker against phishing)
  --breakglass-user NAME       emergency user who logs in with an SSH key only
  --no-breakglass              explicitly run without an emergency user
  --force-weak                 allow --auth wallet --flow client (phishing-prone)
  --server-name NAME           extra server name (repeatable); hostname -s, hostname -f
                               and global IPv4 addresses are added automatically
  --user NAME --address ADDR   allow ADDR for login NAME (repeatable); ADDR is eip155:0x…,
                               solana:<base58>, or 'near:<account> ed25519:<base58 key>'
  --max-skew N                 client flow: accepted clock difference, seconds (120)
  --challenge-ttl N            server flow: challenge lifetime, seconds (120)
  --base-url URL               download binaries from URL instead of the release
  --binary-dir PATH            take binaries from PATH, no download
  --yes                        do not ask for confirmation

Other modes:
  --add-address NAME ADDR      only add ADDR to NAME's allowlist (repeatable)
  --uninstall                  remove the server part (allowlists are kept)
  --version, --help
EOF
}

need_value() {
	if [[ $# -lt 2 || -z $2 ]]; then
		die "$1 needs a value"
	fi
}

valid_user() { [[ $1 =~ $USER_RE ]]; }

# base58_len S: how many bytes the base58 string S decodes to (S has only
# alphabet characters). Long arithmetic on little-endian base-256 digits.
base58_len() {
	local s=$1 i j d carry zeros=0 lead=1 prefix
	local -a n=()
	for ((i = 0; i < ${#s}; i++)); do
		prefix=${BASE58_ALPHABET%%"${s:i:1}"*}
		d=${#prefix}
		if ((lead && d == 0)); then
			zeros=$((zeros + 1))
			continue
		fi
		lead=0
		carry=$d
		for ((j = 0; j < ${#n[@]}; j++)); do
			carry=$((n[j] * 58 + carry))
			n[j]=$((carry & 255))
			carry=$((carry >> 8))
		done
		while ((carry > 0)); do
			n+=($((carry & 255)))
			carry=$((carry >> 8))
		done
	done
	printf '%d' $((zeros + ${#n[@]}))
}

# normalize_addr ADDR: the canonical allowlist form. EVM addresses are
# lowercased; Solana accounts are base58 public keys and keep their case
# (wallet-verify also rejects keys that are not valid curve points); NEAR
# entries are an account ID and the ed25519 key that signs for it.
normalize_addr() {
	local id key
	if [[ $1 =~ $EVM_ADDR_RE ]]; then
		printf '%s' "${1,,}"
	elif [[ $1 =~ $SOLANA_ADDR_RE ]] && [[ $(base58_len "${1#solana:}") == 32 && ${1#solana:} != 11111111111111111111111111111111 ]]; then
		printf '%s' "$1"
	elif [[ $1 =~ $NEAR_ADDR_RE ]]; then
		id=${BASH_REMATCH[1]} key=${BASH_REMATCH[5]}
		((${#id} >= 2 && ${#id} <= 64)) || die "address '$1': a NEAR account ID has 2 to 64 characters"
		[[ $(base58_len "$key") == 32 && $key != 11111111111111111111111111111111 ]] ||
			die "address '$1': the key is not a base58 ed25519 public key"
		printf '%s' "$1"
	else
		die "address '$1' is none of eip155:0x followed by 40 hex digits, solana:<base58 public key>, 'near:<account> ed25519:<base58 public key>'"
	fi
}

valid_seconds() { [[ $1 =~ ^[0-9]{1,4}$ ]] && ((10#$1 >= 1 && 10#$1 <= 3600)); }

parse_args() {
	local cur_user="" mode_set="" addr
	while [[ $# -gt 0 ]]; do
		case $1 in
		--auth)
			need_value "$@"
			case $2 in 2fa | wallet | either) AUTH=$2 ;; *) die "--auth must be 2fa, wallet or either" ;; esac
			shift 2
			;;
		--flow)
			need_value "$@"
			case $2 in client | server) FLOW=$2 ;; *) die "--flow must be client or server" ;; esac
			shift 2
			;;
		--breakglass-user)
			need_value "$@"
			BREAKGLASS=$2
			shift 2
			;;
		--no-breakglass)
			NO_BREAKGLASS=1
			shift
			;;
		--force-weak)
			FORCE_WEAK=1
			shift
			;;
		--server-name)
			need_value "$@"
			[[ $2 =~ $NAME_RE ]] || die "--server-name '$2' must be 1-64 characters of [A-Za-z0-9._-]"
			EXTRA_NAMES+=("$2")
			shift 2
			;;
		--user)
			need_value "$@"
			valid_user "$2" || die "--user '$2' is not a valid login name"
			cur_user=$2
			shift 2
			;;
		--address)
			need_value "$@"
			[[ -n $cur_user ]] || die "--address must follow --user NAME"
			addr=$(normalize_addr "$2")
			ALLOW_USERS+=("$cur_user")
			ALLOW_ADDRS+=("$addr")
			shift 2
			;;
		--add-address)
			if [[ $# -lt 3 ]]; then die "--add-address needs NAME and ADDR"; fi
			[[ -z $mode_set || $mode_set == add ]] || die "--add-address and --$mode_set cannot be combined"
			mode_set=add
			valid_user "$2" || die "--add-address: '$2' is not a valid login name"
			addr=$(normalize_addr "$3")
			ALLOW_USERS+=("$2")
			ALLOW_ADDRS+=("$addr")
			shift 3
			;;
		--max-skew)
			need_value "$@"
			valid_seconds "$2" || die "--max-skew must be 1-3600 seconds"
			MAX_SKEW=$((10#$2))
			shift 2
			;;
		--challenge-ttl)
			need_value "$@"
			valid_seconds "$2" || die "--challenge-ttl must be 1-3600 seconds"
			CHALLENGE_TTL=$((10#$2))
			shift 2
			;;
		--base-url)
			need_value "$@"
			[[ $2 =~ ^https?://[^[:space:]]+$ ]] || die "--base-url must be an http(s) URL"
			BASE_URL=${2%/}
			shift 2
			;;
		--binary-dir)
			need_value "$@"
			[[ -d $2 ]] || die "--binary-dir '$2' is not a directory"
			BINARY_DIR=$2
			shift 2
			;;
		--uninstall)
			[[ -z $mode_set || $mode_set == uninstall ]] || die "--uninstall and --add-address cannot be combined"
			mode_set=uninstall
			shift
			;;
		--yes | -y)
			YES=1
			shift
			;;
		--help | -h)
			usage
			exit 0
			;;
		--version)
			printf 'wssh install.sh %s\n' "$WSSH_VERSION"
			exit 0
			;;
		*)
			die "unknown option '$1' (see --help)"
			;;
		esac
	done
	if [[ -n $mode_set ]]; then
		MODE=$mode_set
	fi
}

validate_install_options() {
	if [[ $BREAKGLASS == "$PLACEHOLDER_USER" ]]; then
		die "--breakglass-user is still the placeholder CHANGE_ME: replace it with an existing user who logs in with an SSH key (used when the wallet is unavailable)"
	fi
	if [[ -n $BREAKGLASS ]]; then
		valid_user "$BREAKGLASS" || die "--breakglass-user '$BREAKGLASS' is not a valid login name"
		if ((NO_BREAKGLASS)); then die "--breakglass-user and --no-breakglass cannot be combined"; fi
	fi
	if [[ $AUTH != either && -z $BREAKGLASS && $NO_BREAKGLASS -eq 0 ]]; then
		die "--auth $AUTH locks out anyone without a working wallet. Pass --breakglass-user NAME (an existing user with ~/.ssh/authorized_keys, SSH key only) or, if you accept the risk, --no-breakglass"
	fi
	if [[ $AUTH == wallet && $FLOW == client && $FORCE_WEAK -eq 0 ]]; then
		die "--auth wallet --flow client is open to phishing: in the client flow the whole signed message is predictable, so any website can ask you to sign a valid login for this server and use it within --max-skew seconds. Use --auth 2fa (SSH key and wallet), or pass --force-weak if you accept this risk"
	fi
}

# --- system checks -----------------------------------------------------------------

check_root() {
	[[ $(id -u) -eq 0 ]] || die "run as root (curl … | sudo bash -s -- …)"
}

os_release_field() {
	(
		# shellcheck disable=SC1091
		. /etc/os-release 2>/dev/null
		printf '%s' "${!1:-}"
	)
}

check_system() {
	check_root
	local id like
	id=$(os_release_field ID)
	like=$(os_release_field ID_LIKE)
	if [[ $id != debian && $id != ubuntu && $like != *debian* ]]; then
		die "only Debian 12+ and Ubuntu 22.04+ are supported (found '${id:-unknown}')"
	fi
	[[ -x /usr/sbin/sshd ]] || die "OpenSSH server not found (/usr/sbin/sshd); install openssh-server first"
	[[ -f $SSHD_CONFIG ]] || die "$SSHD_CONFIG not found"
	if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_CONFIG"; then
		die "$SSHD_CONFIG does not include $SSHD_DROPIN_DIR/*.conf; add 'Include /etc/ssh/sshd_config.d/*.conf' at the top of it"
	fi
	[[ -f $PAM_SSHD ]] || die "$PAM_SSHD not found"
	grep -q '^@include common-auth' "$PAM_SSHD" || die "$PAM_SSHD has no '@include common-auth' line to insert before"
	[[ -f $HOSTKEY ]] || die "$HOSTKEY not found; create host keys with: ssh-keygen -A"
	command -v runuser >/dev/null || die "runuser (util-linux) is required"
	command -v sha256sum >/dev/null || die "sha256sum is required"
	if [[ -z $BINARY_DIR ]]; then
		command -v curl >/dev/null || die "curl is required"
	fi
}

detect_arch() {
	case $(uname -m) in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported architecture $(uname -m) (amd64 and arm64 only)" ;;
	esac
}

check_rendered() {
	if [[ $WSSH_VERSION == @* ]]; then
		die "this install.sh comes from the source tree and has no embedded checksums; use the install.sh of a release (or 'make dist')"
	fi
}

# --- confirmation ------------------------------------------------------------------

confirm() {
	if ((YES)); then
		return 0
	fi
	local answer=""
	# stdin is the script itself when piped from curl; ask the terminal.
	if ! { exec 3<>/dev/tty; } 2>/dev/null; then
		die "no terminal to ask for confirmation (/dev/tty unavailable); review the plan above and re-run with --yes"
	fi
	printf 'Proceed? [y/N] ' >&3
	read -r answer <&3 || answer=""
	exec 3>&-
	case $answer in
	y | Y | yes | YES) return 0 ;;
	*) die "aborted, nothing was changed" ;;
	esac
}

# --- binaries ----------------------------------------------------------------------

expected_sha() {
	local var="EXPECTED_SHA256_${1}_${ARCH}"
	printf '%s' "${!var}"
}

# fetch_binary NAME FILE: download or copy a release file into WORKDIR and
# verify it against the checksum embedded in this script.
fetch_binary() {
	local name=$1 file=$2 want got
	want=$(expected_sha "$name")
	[[ $want =~ ^[0-9a-f]{64}$ ]] || die "this install.sh has no checksum for $file"
	if [[ -n $BINARY_DIR ]]; then
		[[ -f $BINARY_DIR/$file ]] || die "$BINARY_DIR/$file not found"
		cp "$BINARY_DIR/$file" "$WORKDIR/$file"
	else
		local url="${BASE_URL:-$DEFAULT_BASE_URL/$WSSH_VERSION}/$file"
		log "downloading $url"
		curl -fsSL --retry 3 -o "$WORKDIR/$file" "$url" || die "download failed: $url"
	fi
	got=$(sha256sum "$WORKDIR/$file" | cut -d' ' -f1)
	if [[ $got != "$want" ]]; then
		die "checksum mismatch for $file (got $got, want $want); nothing was installed"
	fi
}

fetch_binaries() {
	fetch_binary wallet_verify "wallet-verify-linux-$ARCH"
	if [[ $FLOW == server ]]; then
		fetch_binary pam_wssh "pam_wssh-linux-$ARCH.so"
	fi
}

install_binaries() {
	install -o root -g root -m 0755 "$WORKDIR/wallet-verify-linux-$ARCH" "$VERIFIER_PATH"
	log "installed $VERIFIER_PATH"
	if [[ $FLOW == server ]]; then
		install -o root -g root -m 0644 "$WORKDIR/pam_wssh-linux-$ARCH.so" "$PAM_DIR/pam_wssh.so"
		log "installed $PAM_DIR/pam_wssh.so"
	fi
}

# find_pam_dir: the directory of pam_unix.so, where PAM looks for modules.
find_pam_dir() {
	local d
	for d in /lib/*-linux-gnu*/security /usr/lib/*-linux-gnu*/security /lib/security /usr/lib/security; do
		if [[ -f $d/pam_unix.so ]]; then
			PAM_DIR=$(cd "$d" && pwd -P)
			return 0
		fi
	done
	die "pam_unix.so not found; cannot tell where PAM modules live"
}

# --- configuration -----------------------------------------------------------------

server_names() {
	local -a names=("${EXTRA_NAMES[@]}")
	local n
	n=$(hostname -s 2>/dev/null || true)
	[[ -n $n ]] && names+=("$n")
	n=$(hostname -f 2>/dev/null || true)
	[[ -n $n ]] && names+=("$n")
	if command -v ip >/dev/null; then
		while read -r n; do names+=("${n%/*}"); done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}')
	else
		for n in $(hostname -I 2>/dev/null || true); do
			[[ $n == *.*.*.* ]] && names+=("$n")
		done
	fi
	local -A seen=()
	local -a out=()
	local lower
	for n in "${names[@]}"; do
		[[ $n =~ $NAME_RE ]] || continue
		lower=${n,,}
		[[ -n ${seen[$lower]:-} ]] && continue
		seen[$lower]=1
		out+=("$n")
	done
	((${#out[@]} > 0)) || die "could not determine any server name; pass --server-name NAME"
	local IFS=,
	printf '%s' "${out[*]}"
}

write_config() {
	local names
	names=$(server_names)
	install -d -o root -g root -m 0755 "$CONFIG_DIR"
	local tmp="$WORKDIR/wssh.conf"
	{
		printf '# managed by wssh install.sh %s\n' "$WSSH_VERSION"
		printf '# names clients use to reach this server (hostname, FQDN, IPv4)\n'
		printf 'server_names = %s\n' "${names//,/, }"
		printf 'hostkey = %s\n' "$HOSTKEY"
		printf 'max_skew = %s\n' "$MAX_SKEW"
		printf 'challenge_ttl = %s\n' "$CHALLENGE_TTL"
		printf 'replay_dir = /run/wssh/seen\n'
		printf 'allowlist = .ssh/authorized_addresses\n'
	} >"$tmp"
	install -o root -g root -m 0644 "$tmp" "$CONFIG_PATH"
	"$VERIFIER_PATH" --config="$CONFIG_PATH" check-config >&2 || die "wallet-verify rejected $CONFIG_PATH"
}

write_tmpfiles() {
	tmpfiles_conf >"$WORKDIR/tmpfiles.conf"
	install -d -o root -g root -m 0755 "${TMPFILES_PATH%/*}"
	install -o root -g root -m 0644 "$WORKDIR/tmpfiles.conf" "$TMPFILES_PATH"
	if command -v systemd-tmpfiles >/dev/null && [[ -d /run/systemd/system ]]; then
		systemd-tmpfiles --create "$TMPFILES_PATH"
	else
		install -d -o root -g root -m 0700 /run/wssh /run/wssh/seen
	fi
}

check_time_sync() {
	local synced=""
	if command -v timedatectl >/dev/null; then
		synced=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)
	fi
	if [[ $synced != yes ]]; then
		warn "the system clock is not confirmed as NTP-synchronized; logins fail if client and server clocks differ by more than $MAX_SKEW s (check: timedatectl)"
	fi
}

# --- backups -----------------------------------------------------------------------

backup_files() {
	BACKUP_TS=$(date -u +%Y%m%dT%H%M%SZ)
	local f
	for f in "$@"; do
		if [[ -e $f ]]; then
			cp -p "$f" "$f.wssh-bak.$BACKUP_TS"
			BACKUPS+=("$f|$f.wssh-bak.$BACKUP_TS")
		else
			BACKUPS+=("$f|")
		fi
	done
}

restore_backups() {
	local entry f b
	for entry in "${BACKUPS[@]}"; do
		f=${entry%%|*}
		b=${entry#*|}
		if [[ -n $b ]]; then
			cp -p "$b" "$f"
		else
			rm -f "$f"
		fi
	done
	log "restored the previous configuration from the .wssh-bak.$BACKUP_TS copies"
}

# replace_file FILE NEW: overwrite FILE in place, keeping its mode and owner.
replace_file() {
	cat "$2" >"$1"
}

# --- PAM and sshd ------------------------------------------------------------------

# ignore=ignore: sshd calls pam_setcred on the auth stack after a successful
# login, and pam_exec answers PAM_IGNORE there; under default=die that fails
# the login ("pam_setcred(): Permission denied"). During pam_authenticate
# pam_exec without a type= option returns only SUCCESS or an error, so the
# wallet check cannot be skipped.
# pam_wssh answers PAM_SUCCESS to pam_setcred itself, so its line keeps the
# plain [success=done default=die] (SPEC 8.3).
pam_line() {
	if [[ $FLOW == server ]]; then
		printf 'auth [success=done default=die] pam_wssh.so verifier=%s config=%s%s' "$VERIFIER_PATH" "$CONFIG_PATH" "$PAM_MARK"
	else
		printf 'auth [success=done ignore=ignore default=die] pam_exec.so expose_authtok quiet %s verify%s' "$VERIFIER_PATH" "$PAM_MARK"
	fi
}

# Drops every line ending with the wssh marker.
remove_pam_line() {
	local tmp="$WORKDIR/pam.sshd"
	awk -v mark="$PAM_MARK" '{
		n = length($0); m = length(mark)
		if (n >= m && substr($0, n - m + 1) == mark) next
		print
	}' "$PAM_SSHD" >"$tmp"
	replace_file "$PAM_SSHD" "$tmp"
}

patch_pam() {
	remove_pam_line
	local tmp="$WORKDIR/pam.sshd" line
	line=$(pam_line)
	awk -v line="$line" '!done && /^@include common-auth/ { print line; done = 1 } { print }' "$PAM_SSHD" >"$tmp"
	replace_file "$PAM_SSHD" "$tmp"
	log "patched $PAM_SSHD"
}

auth_methods() {
	case $AUTH in
	2fa) printf 'publickey,keyboard-interactive' ;;
	wallet) printf 'keyboard-interactive' ;;
	either) printf 'publickey keyboard-interactive' ;;
	esac
}

write_sshd_dropin() {
	local tmp="$WORKDIR/10-wssh.conf"
	{
		printf '# managed by wssh install.sh\n'
		printf 'UsePAM yes\n'
		printf 'KbdInteractiveAuthentication yes\n'
		printf 'PasswordAuthentication no\n'
		printf 'AuthenticationMethods %s\n' "$(auth_methods)"
	} >"$tmp"
	install -o root -g root -m 0644 "$tmp" "$SSHD_DROPIN"
	log "wrote $SSHD_DROPIN"
}

remove_breakglass_block() {
	local tmp="$WORKDIR/sshd_config"
	awk -v b="$BG_BEGIN" -v e="$BG_END" '$0 == b { skip = 1; next } skip && $0 == e { skip = 0; next } !skip' "$SSHD_CONFIG" >"$tmp"
	replace_file "$SSHD_CONFIG" "$tmp"
}

user_home() {
	getent passwd "$1" | cut -d: -f6
}

check_breakglass_user() {
	[[ -z $BREAKGLASS ]] && return 0
	getent passwd "$BREAKGLASS" >/dev/null || die "emergency user '$BREAKGLASS' does not exist; create it and add its SSH key first"
	local home keys
	home=$(user_home "$BREAKGLASS")
	keys="$home/.ssh/authorized_keys"
	if [[ ! -s $keys ]] || ! grep -Eq '^[^#[:space:]]' "$keys"; then
		die "emergency user '$BREAKGLASS' has no SSH keys in $keys; without them the emergency access would not work"
	fi
}

setup_breakglass() {
	if [[ -z $BREAKGLASS ]]; then
		if ((NO_BREAKGLASS)) && grep -qxF "$BG_BEGIN" "$SSHD_CONFIG"; then
			warn "--no-breakglass: the existing emergency user block in $SSHD_CONFIG is left as it is"
		fi
		return 0
	fi
	remove_breakglass_block
	{
		printf '%s\n' "$BG_BEGIN"
		printf 'Match User %s\n' "$BREAKGLASS"
		printf '    AuthenticationMethods publickey\n'
		printf '%s\n' "$BG_END"
	} >>"$SSHD_CONFIG"
	log "emergency user $BREAKGLASS: SSH key only (block at the end of $SSHD_CONFIG)"
}

# sshd -T prints the effective configuration; make sure our settings win.
check_effective_config() {
	local eff want
	eff=$(/usr/sbin/sshd -T 2>/dev/null) || return 1
	want=$(auth_methods)
	grep -qx 'usepam yes' <<<"$eff" || return 1
	grep -qx 'kbdinteractiveauthentication yes' <<<"$eff" || return 1
	grep -qx "authenticationmethods ${want}" <<<"$eff" || return 1
	if [[ -n $BREAKGLASS ]]; then
		eff=$(/usr/sbin/sshd -T -C "user=$BREAKGLASS,host=localhost,addr=127.0.0.1" 2>/dev/null) || return 1
		grep -qx 'authenticationmethods publickey' <<<"$eff" || return 1
	fi
}

reload_sshd() {
	if command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; then
		if systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; then
			log "reloaded sshd"
			return 0
		fi
		if systemctl is-active --quiet ssh.socket 2>/dev/null; then
			log "sshd is socket-activated; new connections use the new configuration"
			return 0
		fi
	fi
	if [[ -s /run/sshd.pid ]] && kill -HUP "$(cat /run/sshd.pid)" 2>/dev/null; then
		log "reloaded sshd (SIGHUP)"
		return 0
	fi
	warn "could not reload sshd automatically; reload it yourself (systemctl reload ssh)"
}

validate_and_reload() {
	if ! /usr/sbin/sshd -t; then
		restore_backups
		die "sshd -t rejected the new configuration; nothing was reloaded"
	fi
	if [[ $MODE == install ]] && ! check_effective_config; then
		restore_backups
		die "sshd's effective configuration does not use the wssh settings (does another file set them earlier?); check: sshd -T | grep -Ei 'usepam|kbdinteractive|authenticationmethods'"
	fi
	reload_sshd
}

# --- allowlists --------------------------------------------------------------------

add_addresses() {
	local i u addr home group file
	for i in "${!ALLOW_USERS[@]}"; do
		u=${ALLOW_USERS[$i]}
		addr=${ALLOW_ADDRS[$i]}
		getent passwd "$u" >/dev/null || die "user '$u' does not exist"
		home=$(user_home "$u")
		[[ -d $home ]] || die "home directory of '$u' ($home) does not exist"
		group=$(id -gn "$u")
		if [[ -L $home/.ssh ]]; then die "$home/.ssh is a symlink; refusing to write through it"; fi
		if [[ ! -d $home/.ssh ]]; then
			install -d -o "$u" -g "$group" -m 0700 "$home/.ssh"
		fi
		file="$home/.ssh/authorized_addresses"
		if [[ -L $file ]]; then die "$file is a symlink; refusing to write through it"; fi
		# Write as the user, so a link planted in the user's home cannot make
		# root write elsewhere.
		# shellcheck disable=SC2016
		# An entry is there already if its words (address, NEAR key) start a
		# line; only EVM addresses compare case-insensitively.
		runuser -u "$u" -- sh -c '
			umask 077
			f=$1 a=$2 ci=$3
			touch "$f" && chmod 0600 "$f" || exit 1
			if awk -v a="$a" -v ci="$ci" '\''
				BEGIN { n = split(a, w, " ") }
				{
					x = $1; y = w[1]
					if (ci) { x = tolower(x); y = tolower(y) }
					if (x == y && (n < 2 || $2 == w[2])) found = 1
				}
				END { exit !found }
			'\'' "$f"; then exit 0; fi
			if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >>"$f"; fi
			printf "%s added by wssh install.sh\n" "$a" >>"$f"
		' sh "$file" "$addr" "$([[ $addr == eip155:* ]] && echo 1)" || die "could not update $file"
		log "allowed $addr for $u ($file)"
	done
}

# --- modes -------------------------------------------------------------------------

print_plan() {
	log "plan:"
	log "  install $VERIFIER_PATH (wallet-verify $WSSH_VERSION, linux/$ARCH)"
	if [[ $FLOW == server ]]; then
		log "  install $PAM_DIR/pam_wssh.so"
	fi
	log "  write $CONFIG_PATH and $TMPFILES_PATH"
	log "  insert the wallet check into $PAM_SSHD (flow: $FLOW)"
	log "  write $SSHD_DROPIN (AuthenticationMethods $(auth_methods))"
	if [[ -n $BREAKGLASS ]]; then
		log "  emergency user $BREAKGLASS: SSH key only (end of $SSHD_CONFIG)"
	fi
	local i
	for i in "${!ALLOW_USERS[@]}"; do
		log "  allow ${ALLOW_ADDRS[$i]} for ${ALLOW_USERS[$i]}"
	done
	log "  back up changed files as *.wssh-bak.<time>, check with sshd -t, reload sshd"
}

do_install() {
	check_system
	check_rendered
	detect_arch
	find_pam_dir
	check_breakglass_user
	local i
	for i in "${!ALLOW_USERS[@]}"; do
		getent passwd "${ALLOW_USERS[$i]}" >/dev/null || die "user '${ALLOW_USERS[$i]}' does not exist"
	done
	WORKDIR=$(mktemp -d)
	# Download and verify before asking, so a bad checksum changes nothing.
	fetch_binaries
	print_plan
	confirm

	install_binaries
	write_config
	write_tmpfiles
	check_time_sync
	backup_files "$PAM_SSHD" "$SSHD_CONFIG" "$SSHD_DROPIN"
	patch_pam
	write_sshd_dropin
	setup_breakglass
	add_addresses
	validate_and_reload

	cat >&2 <<EOF

  ==========================================================================
   wssh is installed (auth: $AUTH, flow: $FLOW).

   DO NOT CLOSE THIS SESSION until you have checked, in a NEW terminal:
     wssh <user>@<this server>
EOF
	if [[ -n $BREAKGLASS ]]; then
		printf '     ssh %s@<this server>      (emergency user, SSH key only)\n' "$BREAKGLASS" >&2
	fi
	cat >&2 <<EOF
   If something is wrong, undo with: install.sh --uninstall
  ==========================================================================
EOF
}

do_add() {
	check_root
	command -v runuser >/dev/null || die "runuser (util-linux) is required"
	log "adding addresses only; sshd and PAM are not touched"
	add_addresses
}

do_uninstall() {
	check_root
	WORKDIR=$(mktemp -d)
	log "plan: remove the wssh line from $PAM_SSHD, the emergency block from $SSHD_CONFIG,"
	log "      $SSHD_DROPIN, $VERIFIER_PATH, pam_wssh.so, $CONFIG_PATH, $TMPFILES_PATH;"
	log "      ~/.ssh/authorized_addresses files are kept"
	confirm
	backup_files "$PAM_SSHD" "$SSHD_CONFIG" "$SSHD_DROPIN"
	if [[ -f $PAM_SSHD ]]; then remove_pam_line; fi
	if [[ -f $SSHD_CONFIG ]]; then remove_breakglass_block; fi
	rm -f "$SSHD_DROPIN"
	validate_and_reload
	rm -f "$VERIFIER_PATH" "$CONFIG_PATH" "$TMPFILES_PATH"
	rmdir "$CONFIG_DIR" 2>/dev/null || true
	local so
	for so in /lib/*/security/pam_wssh.so /usr/lib/*/security/pam_wssh.so /lib/security/pam_wssh.so /usr/lib/security/pam_wssh.so; do
		if [[ -e $so ]]; then rm -f "$so"; fi
	done
	log "wssh removed"
}

describe_action() {
	case $MODE in
	install) printf 'install (auth %s, flow %s)' "$AUTH" "$FLOW" ;;
	add) printf 'add %d address(es) to allowlists' "${#ALLOW_USERS[@]}" ;;
	uninstall) printf 'uninstall' ;;
	esac
}

main() {
	trap cleanup EXIT
	parse_args "$@"
	# First line: version and action (SPEC 8.2.1).
	printf 'wssh install.sh %s: %s\n' "$WSSH_VERSION" "$(describe_action)" >&2
	case $MODE in
	install)
		validate_install_options
		do_install
		;;
	add) do_add ;;
	uninstall) do_uninstall ;;
	esac
}

main "$@"
