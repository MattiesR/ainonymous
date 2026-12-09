#!/bin/bash
cd "$(dirname "$0")"
# Ask the gateway to shut down first, over the operator socket. SIGTERM skips
# its cleanup, which leaves Chromium running -- and a snap-confined Chromium
# cannot be killed, so the next start found a stranger on the debug port and
# (before browser.py learned to refuse) would have attached to it.
L="${GW_LOCAL_SOCK:-${XDG_RUNTIME_DIR:-/tmp}/privacy-gw-local.sock}"
[ -S "$L" ] && ./.venv/bin/python - "$L" <<'EOF' >/dev/null 2>&1
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(20); s.connect(sys.argv[1]); s.sendall(b"__quit__"); s.recv(64)
EOF
sleep 2
for f in logs/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
# the vault is a child of the gateway and outlives it: it holds its own
# socket, so the next start would attach to the previous session's vault and
# (being the ledger's only writer) keep appending to a chain whose key the new
# session no longer has. That is how a broken chain was found, not guessed.
for S in "${VAULT_SOCK:-${XDG_RUNTIME_DIR:-/tmp}/privacy-vault.sock}" \
         "${VERIFY_SOCK:-${XDG_RUNTIME_DIR:-/tmp}/privacy-verify.sock}"; do
  [ -f "$S.pid" ] && kill "$(cat "$S.pid")" 2>/dev/null
  rm -f "$S" "$S.pid"
done
echo "stopped"
