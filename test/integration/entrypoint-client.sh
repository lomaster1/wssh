#!/bin/bash
# Serves /it/srv over HTTP on :8080 and stays up for docker exec.
set -euo pipefail
if [[ -n ${TZ:-} ]]; then
	ln -sf "/usr/share/zoneinfo/$TZ" /etc/localtime
	echo "$TZ" >/etc/timezone
fi
install -d -m 0700 /root/.ssh /root/.config/wssh
cp /it/config.toml /root/.config/wssh/config.toml
install -m 0755 /it/bin/wssh /usr/local/bin/wssh
cd /it/srv
exec python3 -m http.server 8080 --bind 0.0.0.0
