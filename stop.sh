#!/bin/bash
cd "$(dirname "$0")"
for f in logs/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
# the vault is a child of the gateway and outlives it: it holds its own
# socket, so the next start would attach to the previous session's vault and
# (being the ledger's only writer) keep appending to a chain whose key the new
# session no longer has. That is how a broken chain was found, not guessed.
V="${VAULT_SOCK:-${XDG_RUNTIME_DIR:-/tmp}/privacy-vault.sock}"
[ -f "$V.pid" ] && kill "$(cat "$V.pid")" 2>/dev/null
rm -f "$V" "$V.pid"
echo "stopped"
