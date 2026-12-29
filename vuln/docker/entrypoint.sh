#!/bin/sh
# Entry point of the aether-vuln image (vuln/Dockerfile).
#   console (default)  migrate the database (alembic upgrade head), then serve the UI + API on $PORT (8080)
#   portal             the Security Center sign-in portal (python -m portal, port 8700)
#   anything else      run as given (python -m app.mirror --status, alembic current, sh ...)
set -e
cd /app
case "${1:-console}" in
  console)
    for d in "${UPLOAD_DIR:-/data/uploads}" "$(dirname "${EASM_DB_PATH:-/data/easm/easm.db}")" "${VULN_MIRROR_DIR:-/data/mirror}"; do
      mkdir -p "$d" 2>/dev/null || true
      if [ ! -w "$d" ]; then
        echo "ERROR: $d is not writable by uid $(id -u). On the host: sudo chown -R $(id -u):$(id -g) <the folder mounted there>" >&2
        echo "       (docker-compose.offline.yml does this with its one-shot data-perms service)." >&2
        exit 1
      fi
    done
    alembic upgrade head
    # No --reload; the asyncio loop keeps every socket in Python, where the offline guard sees it.
    # --proxy-headers trusts X-Forwarded-* only from FORWARDED_ALLOW_IPS (default 127.0.0.1): set it to the
    # address of a TLS proxy in front of this container, if there is one.
    exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8080}" --loop asyncio --proxy-headers \
      --timeout-keep-alive 75
    ;;
  portal)
    shift
    exec python -m portal "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
