#!/bin/bash
# Scripted end-to-end run against the small mock app (app/server.py), ending in
# the local leak audit. Everything printed by ./gwc is what a remote model would
# have received; everything else stays on this machine.
set -e
cd "$(dirname "$0")"
PY=./.venv/bin/python
[ -x "$PY" ] || { echo "no venv yet -- run ./setup.sh first"; exit 1; }

for f in logs/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
rm -f logs/vault.json logs/egress.log logs/local.log out/*.csv
sleep 1

$PY app/server.py       > logs/app.log 2>&1 & echo $! > logs/app.pid
$PY gateway/gw.py serve > logs/gw.log  2>&1 & echo $! > logs/gw.pid
sleep 6

echo "### 1. the login page, as the remote model sees it"
./gwc open /login
echo "### 2. sign in -- the model names credentials, never reads them"
./gwc fill e4 '[SECRET_APP_USER]'
./gwc fill e7 '[SECRET_APP_PASS]'
./gwc click e8
echo "### 3. navigate to reports"
./gwc click e2
echo "### 4. filter by a region the model cannot read, and a minimum MRR"
./gwc fill e13 '[PLACE_001]'
./gwc fill e15 '2000'
./gwc click e16
echo "### 5. export"
./gwc export e13
./gwc files
./gwc audit
echo
echo "### 6. local leak audit (operator only)"
$PY audit.py
