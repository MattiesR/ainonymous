#!/bin/bash
# Start the local processes and leave them running.
#   app    127.0.0.1:8711  the confidential application (seed-generated portal)
#   left   127.0.0.1:8710  pass-through to the app: browse here
#   right  127.0.0.1:8714  what Claude sees, follows the left window, display only
#   gw     unix socket     the gateway the remote model drives with ./gwc
#   vault  unix socket     the pseudonym map and the audit ledger, own process
#   verify unix socket     the independent whitelist check, own process
#                          (both started by the gateway; ./gwl is the operator side)
#   viewer 127.0.0.1:8712  text split screen (optional second view)
#
#   --warm   keep the classifier cache (fast, but revisits are pre-judged).
#            ./provision.py --crawl fills that cache once per deployment.
#   default  cold cache: the local model judges every string as you explore
#
#   GW_MODE=strict  re-pseudonymise every value on every snapshot, so nothing
#                   links across pages; no ordinals; k-anonymity floor on
#                   counts. See docs/IMPLEMENTATION-PLAN.md §3.27.
cd "$(dirname "$0")"
PY=./.venv/bin/python
[ -x "$PY" ] || { echo "no venv yet -- run ./setup.sh first"; exit 1; }
./stop.sh >/dev/null
sleep 1
if [ "$1" != "--warm" ]; then
  rm -f logs/clf-cache.json logs/vault.json logs/decisions.jsonl logs/egress.log \
        logs/ledger.jsonl logs/ledger.jsonl.key logs/ledger.jsonl.head
  echo "cold start: classifier cache and vault cleared"
fi
$PY app/bigapp.py       > logs/app.log    2>&1 & echo $! > logs/app.pid
$PY gateway/gw.py serve > logs/gw.log     2>&1 & echo $! > logs/gw.pid
sleep 6
$PY mirror.py           > logs/mirror.log 2>&1 & echo $! > logs/mirror.pid
$PY viewer.py           > logs/viewer.log 2>&1 & echo $! > logs/viewer.pid
sleep 2
echo "app    : $(head -1 logs/app.log)"
echo "gateway: $(head -1 logs/gw.log)"
sed 's/^/mirror : /' logs/mirror.log
echo "viewer : $(head -1 logs/viewer.log)"
echo
echo "  LEFT  (click here) http://127.0.0.1:8710/login"
echo "  RIGHT (just watch) http://127.0.0.1:8714"
