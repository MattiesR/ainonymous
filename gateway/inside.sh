#!/bin/sh
# Stage two of ./isolate.sh, running inside the namespace as our real uid.
# Starts the relay (unless RELAY=0) and then execs the command, so the command
# is the namespace's init-like process and exits with its own status.
cd "$(dirname "$0")/.."
if [ "${RELAY:-1}" = 1 ]; then
  ./.venv/bin/python gateway/relay.py >>logs/relay.log 2>&1 &
  # wait for it rather than sleeping blind: a race here looks exactly like a
  # network failure from inside, and that is a confusing thing to debug
  i=0
  while [ $i -lt 50 ]; do
    if ./.venv/bin/python -c "
import socket,os,sys
s=socket.socket(); s.settimeout(0.3)
sys.exit(0 if s.connect_ex(('127.0.0.1', int(os.environ.get('RELAY_PORT','8721'))))==0 else 1)"; then
      break
    fi
    i=$((i+1))
  done
fi
exec "$@"
