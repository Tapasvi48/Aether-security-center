# syntax=docker/dockerfile:1
# Aether Security Center - Vulnerability Management: ONE image for the VM (docs/offline-vm.md, docs/sync.md).
#
#   docker build -f vuln/Dockerfile -t aether-vuln:offline .          (run from the REPOSITORY ROOT)
#
# One container serves the built UI and the API on port 8080 (no nginx): FastAPI serves /api/* and the UI's files,
# with every other path falling back to index.html (the UI's own routes). It also carries:
#   - postgresql-client 16 (pg_dump / pg_restore / psql) for the laptop -> VM sync (app/mirror.py) and vmctl.py;
#   - the Security Center sign-in portal (portal/), so `python -m portal` can run from this image on this VM.
# The database stays the stock postgres:16-alpine image.

# ---- 1. the UI: Vite build, the API on the same origin (/api) ----
FROM node:20-alpine AS ui
WORKDIR /ui
COPY vuln/frontend/package.json vuln/frontend/package-lock.json ./
# Optional, behind a TLS-inspecting proxy (Zscaler and the like): its root CA for the BUILD only, never stored in
# the image:  docker build --secret id=build_ca,src=/path/to/proxy-root-ca.crt -f vuln/Dockerfile ...
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; \
    npm ci --no-audit --no-fund
COPY vuln/frontend/ ./
# The console calls the API on its own origin: the backend below serves both.
ENV VITE_API_BASE_URL=same-origin
RUN npx vite build

# ---- 2. PostgreSQL 16 client tools and the shared libraries they need (Debian build, like the runtime below) ----
FROM postgres:16-bookworm AS pgclient
RUN set -e; mkdir -p /opt/pgclient/bin /opt/pgclient/lib; \
    for b in pg_dump pg_restore psql pg_isready; do cp /usr/lib/postgresql/16/bin/$b /opt/pgclient/bin/; done; \
    for b in /opt/pgclient/bin/*; do ldd "$b" | awk '$2 == "=>" && $3 ~ /^\// {print $3}'; done | sort -u \
      | grep -vE '/(libc|libm|libpthread|libdl|librt|libresolv|ld-linux[^/]*)\.so' \
      | while read -r lib; do cp -L "$lib" /opt/pgclient/lib/; done; \
    ls /opt/pgclient/lib

# ---- 3. the backend (Python 3.12) with the built UI ----
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# PostgreSQL 16 client tools (pg_dump / pg_restore / psql / pg_isready), taken from the official postgres:16 image
# with the libraries they link (stage pgclient): the same major version as the database, no apt repository needed.
COPY --from=pgclient /opt/pgclient /opt/pgclient
RUN set -e; for b in pg_dump pg_restore psql pg_isready; do \
      printf '#!/bin/sh\nLD_LIBRARY_PATH=/opt/pgclient/lib exec /opt/pgclient/bin/%s "$@"\n' "$b" > "/usr/local/bin/$b"; \
      chmod 0755 "/usr/local/bin/$b"; \
    done; pg_dump --version; pg_restore --version; psql --version

WORKDIR /app
COPY vuln/backend/requirements.txt ./requirements.txt
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/build_ca > /tmp/build-ca.pem; export PIP_CERT=/tmp/build-ca.pem; \
    fi; \
    pip install --no-cache-dir -r requirements.txt; rm -f /tmp/build-ca.pem

COPY vuln/backend/ /app/
COPY portal/ /app/portal/
COPY --from=ui /ui/dist /app/ui
COPY vuln/docker/entrypoint.sh /usr/local/bin/aether-vuln-entrypoint
RUN chmod 0755 /usr/local/bin/aether-vuln-entrypoint \
    && groupadd --system --gid 10001 aether \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin aether \
    && mkdir -p /data/uploads /data/easm /data/mirror \
    && chown -R aether:aether /data

ENV UI_DIR=/app/ui \
    UPLOAD_DIR=/data/uploads \
    EASM_DB_PATH=/data/easm/easm.db \
    VULN_MIRROR_DIR=/data/mirror \
    PORT=8080 \
    FORWARDED_ALLOW_IPS=127.0.0.1

USER aether
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=10s --start-period=90s --retries=20 \
    CMD python -c "import os,sys,urllib.request as u; o=u.build_opener(u.ProxyHandler({})); sys.exit(0 if o.open('http://127.0.0.1:%s/api/health' % os.environ.get('PORT','8080'), timeout=5).status == 200 else 1)"
ENTRYPOINT ["aether-vuln-entrypoint"]
# `docker run ... aether-vuln python -m portal` (or any other command) runs that instead of the console.
CMD ["console"]
