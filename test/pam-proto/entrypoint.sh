#!/bin/sh
# MODULE_LINE is the PAM module and its arguments, e.g. "pam_proto_bindings.so answer=pong".
set -eu
sed -i '/# proto$/d' /etc/pam.d/sshd
sed -i "/^@include common-auth/i auth [success=done default=die] ${MODULE_LINE}  # proto" /etc/pam.d/sshd
rsyslogd 2>/dev/null || true
ssh-keygen -A >/dev/null
exec /usr/sbin/sshd -D -e
