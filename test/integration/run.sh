#!/usr/bin/env bash
# Stage 1a integration tests (SPEC 10 "Этап 1a", SPEC 8.6).
#
# A Debian 12 sshd container is set up only through install.sh, served over
# HTTP from the client container; the client logs in with wssh built with
# the devsigner tag (test signer, never in release builds). Each check looks
# at the login result and, for wallet checks, at the reason wallet-verify
# logged on the server.
#
#   test/integration/run.sh            (needs docker and go)
# Single-quoted bash -c bodies expand in the container, not here.
# shellcheck disable=SC2016
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
GO=${GO:-go}

readonly VERSION=v0.0.0-it
readonly WEB=http://client:8080
readonly BASE=$WEB/releases
readonly ID=wssh-it-$$
# devsigner's default key is Hardhat account #0; #1 is a second wallet.
readonly ADDR0=eip155:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
readonly KEY1=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
readonly ADDR1=eip155:0x70997970c51812dc3a010c7d01b50e0d17dc79c8
readonly ALICE_KEY=(-i /it/keys/alice -o IdentitiesOnly=yes)

ARCH=""
CLIENT=""
SERVER=""
SERVER_N=0
ORIG_PAM=""
ORIG_SSHD=""
PASS=0
FAILED=()

cleanup() {
	local ids
	ids=$(docker ps -aq --filter "label=wssh-it=$ID" 2>/dev/null || true)
	if [[ -n $ids ]]; then
		# shellcheck disable=SC2086
		docker rm -f $ids >/dev/null 2>&1 || true
	fi
	docker network rm "$ID" >/dev/null 2>&1 || true
}

section() { printf '\n== %s\n' "$*"; }

ok() {
	PASS=$((PASS + 1))
	printf '  ok    %s\n' "$1"
}

bad() {
	FAILED+=("$1")
	printf '  FAIL  %s\n' "$1"
	if [[ -n ${2:-} ]]; then
		tail -n 25 <<<"$2" | while IFS= read -r l; do printf '        | %s\n' "$l"; done
	fi
}

srv() { docker exec "$SERVER" "$@"; }
cli() { docker exec "$CLIENT" "$@"; }

# --- setup -------------------------------------------------------------------------

build() {
	section "build"
	ARCH=$($GO env GOARCH)
	rm -rf out
	mkdir -p out/bin out/keys "out/srv/releases/$VERSION" out/srv/tampered out/srv/truncated
	(
		cd "$ROOT"
		CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH $GO build -trimpath -tags devsigner \
			-ldflags "-X main.version=$VERSION -X main.releaseBaseURL=$BASE" \
			-o test/integration/out/bin/wssh ./client/cmd/wssh
		CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH $GO build -trimpath -ldflags "-s -w" \
			-o "test/integration/out/bin/wallet-verify-linux-$ARCH" ./server/cmd/wallet-verify
	)
	local rel="out/srv/releases/$VERSION"
	"$ROOT/server/deploy/render-install.sh" "$VERSION" out/bin "$rel/install.sh" "$BASE"
	cp "out/bin/wallet-verify-linux-$ARCH" "$rel/"
	# Tampered binary: one extra byte.
	cp "out/bin/wallet-verify-linux-$ARCH" out/srv/tampered/
	printf 'x' >>"out/srv/tampered/wallet-verify-linux-$ARCH"
	# Download cut in the middle.
	local size
	size=$(stat -c %s "$rel/install.sh")
	head -c $((size * 6 / 10)) "$rel/install.sh" >out/srv/truncated/install.sh
	local u
	for u in alice bob rescue; do
		ssh-keygen -q -t ed25519 -N '' -C "$u@wssh-it" -f "out/keys/$u"
	done
	printf 'release_base_url = "%s"\n' "$BASE" >out/config.toml
	docker build -q -t wssh-it-server -f Dockerfile.server . >/dev/null
	docker build -q -t wssh-it-client -f Dockerfile.client . >/dev/null
	echo "  built wssh (devsigner) and wallet-verify for linux/$ARCH, rendered install.sh $VERSION"
}

start_client() {
	docker network create --label "wssh-it=$ID" "$ID" >/dev/null
	CLIENT=$ID-client
	docker run -d --name "$CLIENT" --label "wssh-it=$ID" --network "$ID" --network-alias client \
		--hostname client -e TZ=America/Los_Angeles -v "$PWD/out:/it:ro" wssh-it-client >/dev/null
	cli bash -c 'for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/8080) 2>/dev/null && exit 0; sleep 0.1; done; exit 1'
}

# start_server TZ: a fresh Debian 12 sshd, reachable from the client as "server".
start_server() {
	if [[ -n $SERVER ]]; then
		docker rm -f "$SERVER" >/dev/null
	fi
	SERVER_N=$((SERVER_N + 1))
	SERVER=$ID-server-$SERVER_N
	docker run -d --name "$SERVER" --label "wssh-it=$ID" --network "$ID" --network-alias server \
		--hostname server -e "TZ=$1" -v "$PWD/out/keys:/it/keys:ro" wssh-it-server >/dev/null
	cli bash -c 'for _ in $(seq 100); do (exec 3<>/dev/tcp/server/22) 2>/dev/null && exit 0; sleep 0.1; done; exit 1'
	sleep 0.3
	cli bash -c 'ssh-keyscan -t ed25519 server 2>/dev/null >/root/.ssh/known_hosts && test -s /root/.ssh/known_hosts'
	ORIG_PAM=$(srv sha256sum /etc/pam.d/sshd)
	ORIG_SSHD=$(srv sha256sum /etc/ssh/sshd_config)
}

# --- helpers -----------------------------------------------------------------------

log_count() {
	local n
	n=$(srv sh -c 'grep -c "wallet-verify" /var/log/auth.log 2>/dev/null' || true)
	printf '%s' "${n:-0}"
}

# new_log BEFORE: wallet-verify syslog lines after the first BEFORE ones,
# waiting a moment for rsyslog.
new_log() {
	local before=$1 _
	for _ in $(seq 30); do
		(($(log_count) > before)) && break
		sleep 0.1
	done
	srv sh -c "grep 'wallet-verify' /var/log/auth.log 2>/dev/null | tail -n +$((before + 1))" || true
}

# login NAME WANT(ok|fail) LOG [docker exec options] -- WSSH_ARGS...
# LOG is a string a new wallet-verify syslog line must contain ("" = none).
login() {
	local name=$1 want=$2 logwant=$3
	shift 3
	local -a opts=()
	while [[ $1 != -- ]]; do
		opts+=("$1")
		shift
	done
	shift
	local before out got logs
	before=$(log_count)
	out=$(docker exec "${opts[@]}" "$CLIENT" wssh --timeout 30s "$@" echo LOGIN-OK 2>&1) || true
	got=fail
	if [[ $out == *LOGIN-OK* ]]; then got=ok; fi
	logs=""
	if [[ -n $logwant ]]; then logs=$(new_log "$before"); fi
	if [[ $got != "$want" ]]; then
		bad "$name (want $want, got $got)" "$out"$'\n'"${logs}"
	elif [[ -n $logwant && $logs != *"$logwant"* ]]; then
		bad "$name (no syslog line with '$logwant')" "$out"$'\n'"${logs}"
	else
		ok "$name"
	fi
}

# plain NAME WANT(ok|fail) SSH_ARGS...: ssh without wssh (no wallet at all).
plain() {
	local name=$1 want=$2 out got=fail
	shift 2
	out=$(cli ssh -n -o BatchMode=yes -o ConnectTimeout=5 "$@" echo LOGIN-OK 2>&1) || true
	if [[ $out == *LOGIN-OK* ]]; then got=ok; fi
	if [[ $got == "$want" ]]; then ok "$name"; else bad "$name (want $want, got $got)" "$out"; fi
}

# installer NAME WANT_RC(0|fail) PATTERN -- COMMAND...: run COMMAND in the
# server, check its exit status and that its output contains PATTERN.
OUT=""
installer() {
	local name=$1 want=$2 pattern=$3 rc=0
	shift 4
	OUT=$(docker exec -i "$SERVER" "$@" 2>&1 </dev/null) || rc=$?
	if [[ $want == 0 && $rc -ne 0 ]] || [[ $want == fail && $rc -eq 0 ]]; then
		bad "$name (exit $rc)" "$OUT"
		return
	fi
	if [[ -n $pattern && $OUT != *"$pattern"* ]]; then
		bad "$name (output lacks '$pattern')" "$OUT"
		return
	fi
	ok "$name"
}

# pipe ARGS...: curl … | bash -s -- ARGS in the server, without a terminal.
pipe_cmd() {
	printf '%s\n' bash -c 'curl -fsSL "$0" | bash -s -- "$@"' "$BASE/$VERSION/install.sh" "$@"
}

pipe() {
	local name=$1 want=$2 pattern=$3
	shift 4
	local -a cmd
	mapfile -t cmd < <(pipe_cmd "$@")
	installer "$name" "$want" "$pattern" -- "${cmd[@]}"
}

# with_tty NAME WANT PATTERN ANSWER CMD: run the shell command CMD in the
# server on a pseudo-terminal and type ANSWER at the prompt.
with_tty() {
	local name=$1 want=$2 pattern=$3 answer=$4 shcmd=$5 rc=0
	OUT=$(printf '%s\n' "$answer" | docker exec -i "$SERVER" script -qec "$shcmd" /dev/null 2>&1) || rc=$?
	if [[ $want == 0 && $rc -ne 0 ]] || [[ $want == fail && $rc -eq 0 ]]; then
		bad "$name (exit $rc)" "$OUT"
		return
	fi
	if [[ -n $pattern && $OUT != *"$pattern"* ]]; then
		bad "$name (output lacks '$pattern')" "$OUT"
		return
	fi
	ok "$name"
}

snapshot() {
	srv bash -c 'sha256sum /etc/pam.d/sshd /etc/ssh/sshd_config; ls -a /etc/pam.d /etc/ssh /etc/ssh/sshd_config.d /usr/local/sbin /home/alice/.ssh; ls -a /etc/wssh /etc/tmpfiles.d 2>&1; true' 2>&1
}

# unchanged NAME BEFORE: the system looks exactly like BEFORE.
unchanged() {
	local now
	now=$(snapshot)
	if [[ $now == "$1" ]]; then ok "$2: system unchanged"; else bad "$2: system changed" "$(diff <(echo "$1") <(echo "$now") || true)"; fi
}

expect_eq() { # NAME GOT WANT
	if [[ $2 == "$3" ]]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi
}

count_lines() { # FILE FIXED-STRING
	srv grep -cF -- "$2" "$1" || true
}

# --- scenarios ---------------------------------------------------------------------

installer_checks() {
	section "install.sh: refusals leave the system untouched (Debian 12)"
	start_server UTC
	local before cmd
	before=$(snapshot)

	cmd=$(cli wssh install-cmd --user alice 2>/dev/null)
	if [[ $cmd == *CHANGE_ME* ]]; then ok "install-cmd without --breakglass-user prints CHANGE_ME"; else bad "install-cmd has no CHANGE_ME" "$cmd"; fi
	with_tty "install-cmd output with CHANGE_ME is rejected" fail "placeholder CHANGE_ME" y "$cmd"
	unchanged "$before" "CHANGE_ME"

	pipe "no /dev/tty and no --yes" fail "no terminal to ask for confirmation" -- \
		--user alice --address "$ADDR0" --breakglass-user rescue
	unchanged "$before" "no /dev/tty"

	with_tty "answer 'n' at the prompt" fail "aborted, nothing was changed" n \
		"curl -fsSL $BASE/$VERSION/install.sh | bash -s -- --user alice --address $ADDR0 --breakglass-user rescue"
	unchanged "$before" "answer n"

	pipe "tampered binary" fail "checksum mismatch" -- \
		--base-url "$WEB/tampered" --user alice --address "$ADDR0" --breakglass-user rescue --yes
	unchanged "$before" "tampered binary"

	installer "truncated script runs nothing" any "" -- \
		bash -c 'curl -fsSL "$0" | bash -s -- "$@"' "$WEB/truncated/install.sh" \
		--user alice --address "$ADDR0" --breakglass-user rescue --yes
	unchanged "$before" "truncated script"

	pipe "--auth wallet --flow client without --force-weak" fail "open to phishing" -- \
		--auth wallet --breakglass-user rescue --yes
	pipe "--auth 2fa without breakglass choice" fail "--breakglass-user NAME" -- --yes
	pipe "emergency user without SSH keys" fail "has no SSH keys" -- --breakglass-user nobody --yes
	pipe "emergency user that does not exist" fail "does not exist" -- --breakglass-user ghost --yes
	pipe "--flow server is not in this release" fail "does not ship yet" -- --flow server --no-breakglass --yes
	unchanged "$before" "option refusals"

	section "install.sh: pipe install, idempotency, auth switch, add-address, uninstall"
	pipe "curl | bash -s -- --base-url … --yes (2fa)" 0 "wssh is installed" -- \
		--base-url "$BASE/$VERSION" --user alice --address "$ADDR0" --breakglass-user rescue --yes
	pipe "second identical run" 0 "wssh is installed" -- \
		--user alice --address "$ADDR0" --breakglass-user rescue --yes
	expect_eq "exactly one '# wssh' line in /etc/pam.d/sshd" "$(count_lines /etc/pam.d/sshd '  # wssh')" 1
	expect_eq "exactly one breakglass block" "$(count_lines /etc/ssh/sshd_config '# BEGIN wssh breakglass')" 1
	expect_eq "address listed once" "$(count_lines /home/alice/.ssh/authorized_addresses "$ADDR0")" 1
	expect_eq "authorized_addresses is 0600 alice" "$(srv stat -c '%a %U' /home/alice/.ssh/authorized_addresses)" "600 alice"
	expect_eq "wallet-verify is 0755 root" "$(srv stat -c '%a %U' /usr/local/sbin/wallet-verify)" "755 root"
	expect_eq "replay dir is 0700 root" "$(srv stat -c '%a %U' /run/wssh/seen)" "700 root"
	login "2fa: SSH key + wallet" ok "result=allow" -- "${ALICE_KEY[@]}" alice@server

	pipe "switch to --auth either" 0 "auth: either" -- --auth either --user alice --address "$ADDR0" --breakglass-user rescue --yes
	expect_eq "still one '# wssh' line" "$(count_lines /etc/pam.d/sshd '  # wssh')" 1
	expect_eq "still one breakglass block" "$(count_lines /etc/ssh/sshd_config '# BEGIN wssh breakglass')" 1
	expect_eq "drop-in has the new AuthenticationMethods" \
		"$(srv grep AuthenticationMethods /etc/ssh/sshd_config.d/10-wssh.conf)" "AuthenticationMethods publickey keyboard-interactive"
	login "either: wallet only" ok "result=allow" -- alice@server
	plain "either: SSH key only" ok "${ALICE_KEY[@]}" alice@server

	local sys
	sys=$(srv sha256sum /etc/pam.d/sshd /etc/ssh/sshd_config /etc/ssh/sshd_config.d/10-wssh.conf)
	pipe "--add-address alice <second wallet>" 0 "allowed $ADDR1 for alice" -- --add-address alice "$ADDR1"
	pipe "--add-address again does not duplicate" 0 "" -- --add-address alice "$ADDR1"
	expect_eq "second address listed once" "$(count_lines /home/alice/.ssh/authorized_addresses "$ADDR1")" 1
	expect_eq "--add-address does not touch PAM or sshd" \
		"$(srv sha256sum /etc/pam.d/sshd /etc/ssh/sshd_config /etc/ssh/sshd_config.d/10-wssh.conf)" "$sys"
	login "login with the added wallet" ok "result=allow" -e "WSSH_DEVSIGNER_KEY=$KEY1" -- alice@server

	pipe "--uninstall --yes" 0 "wssh removed" -- --uninstall --yes
	expect_eq "/etc/pam.d/sshd is back to the original" "$(srv sha256sum /etc/pam.d/sshd)" "$ORIG_PAM"
	expect_eq "/etc/ssh/sshd_config is back to the original" "$(srv sha256sum /etc/ssh/sshd_config)" "$ORIG_SSHD"
	expect_eq "binary, drop-in, configs removed" \
		"$(srv bash -c 'ls /usr/local/sbin/wallet-verify /etc/ssh/sshd_config.d/10-wssh.conf /etc/wssh/wssh.conf /etc/tmpfiles.d/wssh.conf 2>/dev/null | wc -l')" 0
	expect_eq "authorized_addresses kept" "$(count_lines /home/alice/.ssh/authorized_addresses "$ADDR0")" 1
	plain "after uninstall: plain SSH key login" ok "${ALICE_KEY[@]}" alice@server
	pipe "second --uninstall" 0 "wssh removed" -- --uninstall --yes
}

client_flow_checks() {
	section "2fa, installed with the unchanged 'wssh install-cmd' output (server TZ=Asia/Tokyo, client TZ=America/Los_Angeles)"
	start_server Asia/Tokyo
	local cmd
	cmd=$(cli wssh install-cmd --user alice --breakglass-user rescue 2>/dev/null)
	printf '%s\n' "$cmd" | sed 's/^/        $ /'
	with_tty "install-cmd output runs unchanged (sudo, curl | bash, answer y)" 0 "wssh is installed" y "$cmd"
	echo "        server: $(srv date '+%H:%M %Z')   client: $(cli date '+%H:%M %Z')"

	login "2fa login, different time zones" ok "result=allow" -- "${ALICE_KEY[@]}" alice@server
	login "2fa without the SSH key" fail "" -- alice@server
	plain "2fa with the SSH key only (no wallet)" fail "${ALICE_KEY[@]}" alice@server

	login "address not in the allowlist" fail "is not in the allowlist of alice" \
		-e "WSSH_DEVSIGNER_KEY=$KEY1" -- "${ALICE_KEY[@]}" alice@server
	login "expired ts (-600 s)" fail "timestamp outside max_skew" \
		-e WSSH_DEVSIGNER_TS_OFFSET=-600 -- "${ALICE_KEY[@]}" alice@server
	login "ts from the future (+600 s)" fail "timestamp outside max_skew" \
		-e WSSH_DEVSIGNER_TS_OFFSET=600 -- "${ALICE_KEY[@]}" alice@server

	cli rm -f /tmp/token
	login "replay: first use" ok "result=allow" -e WSSH_DEVSIGNER_RECORD=/tmp/token -- "${ALICE_KEY[@]}" alice@server
	login "replay: same token again" fail "replayed message" -e WSSH_DEVSIGNER_REPLAY=/tmp/token -- "${ALICE_KEY[@]}" alice@server

	local otherfp
	otherfp=$(ssh-keygen -lf out/keys/rescue.pub | awk '{print $2}')
	login "signed for another host key" fail "bad signature" \
		-e "WSSH_DEVSIGNER_HOST=$otherfp" -- "${ALICE_KEY[@]}" alice@server
	login "signed for a name not in server_names" fail "is not in server_names" \
		-e WSSH_DEVSIGNER_SERVER=evil.example -- "${ALICE_KEY[@]}" alice@server
	login "signed for another user" fail "bad signature" \
		-e WSSH_DEVSIGNER_USER=bob -- "${ALICE_KEY[@]}" alice@server
	login "bob with alice's wallet (no allowlist)" fail "allowlist" -- -i /it/keys/bob -o IdentitiesOnly=yes bob@server

	login "broken token" fail "malformed token" \
		-e "WSSH_DEVSIGNER_TOKEN=v1:eip155:garbage" -- "${ALICE_KEY[@]}" alice@server
	login "too long token (700 bytes)" fail "malformed token" \
		-e "WSSH_DEVSIGNER_TOKEN=v1:$(printf '%0697d' 0)" -- "${ALICE_KEY[@]}" alice@server

	srv chmod 0664 /home/alice/.ssh/authorized_addresses
	login "authorized_addresses writable by group" fail "writable by group or others" -- "${ALICE_KEY[@]}" alice@server
	srv chmod 0600 /home/alice/.ssh/authorized_addresses
	srv chmod 0775 /home/alice/.ssh
	login ".ssh directory writable by group" fail "writable by group or others" -- "${ALICE_KEY[@]}" alice@server
	srv chmod 0700 /home/alice/.ssh
	login "permissions fixed: login works again" ok "result=allow" -- "${ALICE_KEY[@]}" alice@server

	login "wallet unavailable (signer broken)" fail "" -e WSSH_DEVSIGNER_KEY=zz -- "${ALICE_KEY[@]}" alice@server
	plain "emergency user, SSH key, no wallet" ok -i /it/keys/rescue -o IdentitiesOnly=yes rescue@server
}

wallet_mode_checks() {
	section "--auth wallet --force-weak"
	start_server UTC
	pipe "install --auth wallet --force-weak" 0 "auth: wallet" -- \
		--auth wallet --force-weak --user alice --address "$ADDR0" --breakglass-user rescue --yes
	login "wallet only, no SSH key" ok "result=allow" -- alice@server
	plain "SSH key alone is not enough" fail "${ALICE_KEY[@]}" alice@server
	plain "emergency user, SSH key" ok -i /it/keys/rescue -o IdentitiesOnly=yes rescue@server
}

main() {
	trap cleanup EXIT
	build
	start_client
	installer_checks
	client_flow_checks
	wallet_mode_checks
	printf '\n%d passed, %d failed\n' "$PASS" "${#FAILED[@]}"
	if ((${#FAILED[@]} > 0)); then
		printf '  failed: %s\n' "${FAILED[@]}"
		exit 1
	fi
}

main "$@"
