#!/bin/sh
# Records the prompt ssh passes to askpass and answers $PROTO_ANSWER for the
# wssh challenge, nothing otherwise.
printf '%s' "$1" > "$PROTO_PROMPT_FILE"
case "$1" in
  *wssh-challenge:v1:*) printf '%s\n' "$PROTO_ANSWER" ;;
  *) exit 1 ;;
esac
