#!/usr/bin/env bash
# Stage 0 PAM prototype check: builds both modules against glibc 2.35 and
# logs in through real sshd on Ubuntu 22.04 and Debian 12.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
docker build -q -t wssh-pam-proto-build -f Dockerfile.build . >/dev/null
docker run --rm -v "$PWD":/src -v wssh-pam-proto-cargo:/root/.cargo/registry wssh-pam-proto-build sh -ec '
  for c in pamsm-proto bindings-proto; do (cd $c && cargo build --release -q); done
  cp pamsm-proto/target/release/libpam_proto_pamsm.so out/pam_proto_pamsm.so
  cp bindings-proto/target/release/libpam_proto_bindings.so out/pam_proto_bindings.so
  for f in out/*.so; do
    echo "$f: needs $(objdump -T "$f" | grep -o "GLIBC_[0-9.]*" | sort -uV | tail -1), size $(stat -c %s "$f")"
  done'

fail=0
check() { # name expected(ok|fail) base module-line answer
  local name=$1 want=$2 base=$3 line=$4 answer=$5 cid port out got prompt_file
  cid=$(docker run -d -p 127.0.0.1::22 -e MODULE_LINE="$line" "wssh-pam-proto-sshd:${base//[:.]/-}")
  port=$(docker port "$cid" 22/tcp | head -1 | sed 's/.*://')
  for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null && break; sleep 0.1; done
  sleep 0.5
  prompt_file=$(mktemp)
  out=$(PROTO_ANSWER="$answer" PROTO_PROMPT_FILE="$prompt_file" SSH_ASKPASS="$PWD/askpass.sh" SSH_ASKPASS_REQUIRE=force \
        ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
            -o PreferredAuthentications=keyboard-interactive -o BatchMode=no -o ConnectTimeout=5 \
            -p "$port" deploy@127.0.0.1 echo LOGIN-OK 2>&1) || true
  if [[ $out == *LOGIN-OK* ]]; then got=ok; else got=fail; fi
  local log
  for _ in $(seq 20); do # rsyslog may write the line a moment later
    log=$(docker exec "$cid" sh -c 'grep pam_wssh_proto /var/log/auth.log 2>/dev/null | tail -1' || true)
    [[ -n $log ]] && break
    sleep 0.2
  done
  printf '%-48s want=%-4s got=%-4s askpass_prompt_len=%s\n    syslog: %s\n' "$name" "$want" "$got" "$(wc -c < "$prompt_file")" "${log:-<none>}"
  head -c 40 "$prompt_file" | sed 's/^/    prompt starts: /'; echo
  [[ $got == "$want" ]] || fail=1
  rm -f "$prompt_file"
  docker rm -f "$cid" >/dev/null
}

for base in ubuntu:22.04 debian:12; do
  docker build -q --build-arg BASE="$base" -t "wssh-pam-proto-sshd:${base//[:.]/-}" -f Dockerfile.sshd . >/dev/null
  for lib in pamsm bindings; do
    check "$base $lib: right answer"   ok   "$base" "pam_proto_$lib.so answer=pong" pong
    check "$base $lib: wrong answer"   fail "$base" "pam_proto_$lib.so answer=pong" nope
    check "$base $lib: unknown argument" fail "$base" "pam_proto_$lib.so answer=pong debug" pong
  done
done
exit $fail
