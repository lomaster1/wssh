#!/bin/bash
# Fresh host key per container, users' SSH keys from /it/keys, then sshd.
set -euo pipefail
if [[ -n ${TZ:-} ]]; then
	ln -sf "/usr/share/zoneinfo/$TZ" /etc/localtime
	echo "$TZ" >/etc/timezone
fi
for u in alice bob rescue; do
	install -d -o "$u" -g "$u" -m 0700 "/home/$u/.ssh"
	if [[ -f /it/keys/$u.pub ]]; then
		install -o "$u" -g "$u" -m 0600 "/it/keys/$u.pub" "/home/$u/.ssh/authorized_keys"
	fi
done
ssh-keygen -A >/dev/null
rsyslogd 2>/dev/null || true
exec /usr/sbin/sshd -D -e
