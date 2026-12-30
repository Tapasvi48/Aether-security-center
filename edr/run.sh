#!/usr/bin/env bash
# One-command start (from anywhere; it works in edr/): creates the venv, builds the UI if needed, runs the server
# (HOST / PORT from .env).
#   ./run.sh              real data (data/edr_assets.db)
#   ./run.sh --rebuild    rebuild the web UI first
#   ./run.sh --demo       sample data in data/demo.db (the real database is not touched, syncing is off)
set -e
cd "$(dirname "$0")"
REBUILD=0
for a in "$@"; do
  case "$a" in
    --rebuild) REBUILD=1 ;;
    --demo) export DEMO=1 ;;
  esac
done
PY=${PYTHON:-$(command -v python3.12 || command -v python3.11 || command -v python3)}
if [ ! -d .venv ]; then "$PY" -m venv .venv; fi
.venv/bin/pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
# URL prefix (default /edr): from the environment, else .env; the UI is rebuilt when it was built for another prefix
if [ -z "${EDR_BASE_PATH+x}" ] && grep -qE '^EDR_BASE_PATH=' .env; then
  export EDR_BASE_PATH="$(grep -E '^EDR_BASE_PATH=' .env | tail -1 | cut -d= -f2-)"
fi
BP="${EDR_BASE_PATH-/edr}"; BP="/${BP#/}"; BP="${BP%/}"
if [ -f frontend/out/index.html ] && ! grep -q "\"$BP/_next/static/" frontend/out/index.html; then
  echo "The web UI was built for another URL prefix: rebuilding it for '${BP:-/}'"; REBUILD=1
fi
if [ ! -d frontend/out ] || [ "$REBUILD" == "1" ]; then
  (cd frontend && npm install --no-audit --no-fund && EDR_BASE_PATH="$BP" npm run build)
fi
HOST=$(grep -E '^HOST=' .env | cut -d= -f2); PORT=$(grep -E '^PORT=' .env | cut -d= -f2)
[ -n "$DEMO" ] && echo "Sample data mode: data/demo.db (your real database is not used)"
echo "Aether Security Center: http://${HOST:-127.0.0.1}:${PORT:-8000}${BP}/"
export EDR_BASE_PATH="$BP"
exec .venv/bin/uvicorn app.main:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"
