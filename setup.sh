#!/bin/bash
# One-time setup. Safe to re-run.
set -e
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  # --copies: this tree may live on a filesystem without symlinks (NTFS)
  python3 -m venv --copies .venv
fi
./.venv/bin/pip -q install -r requirements.txt
[ -f secrets.json ] || cp secrets.example.json secrets.json
mkdir -p logs out

echo "venv       : $(./.venv/bin/python -V)"
command -v ollama >/dev/null \
  && echo "ollama     : $(ollama --version 2>/dev/null | head -1)" \
  || echo "ollama     : NOT FOUND -- the local classifier needs it"
if curl -sf -m 3 http://127.0.0.1:11434/api/tags >/dev/null; then
  if curl -s -m 3 http://127.0.0.1:11434/api/tags | grep -q "${SCRUB_MODEL:-qwen3:8b}"; then
    echo "model      : ${SCRUB_MODEL:-qwen3:8b} present"
  else
    echo "model      : MISSING -- run: ollama pull ${SCRUB_MODEL:-qwen3:8b}"
  fi
else
  echo "ollama     : not responding on 127.0.0.1:11434 -- start it first"
fi
for b in "${CHROME_BIN:-/usr/bin/chromium-browser}" /usr/bin/chromium /usr/bin/google-chrome; do
  [ -x "$b" ] && { echo "chromium   : $b"; break; }
done
echo
echo "next: ./start.sh   then open http://127.0.0.1:8710/login and http://127.0.0.1:8714"
