# Laptop / development image of the backend (docker-compose.yml: --reload, source mounted at /app).
# The VM runs the single image vuln/Dockerfile instead (UI + API in one container).

# PostgreSQL 16 client tools for the laptop -> VM sync (app/mirror.py runs pg_dump 16: the VM's pg_restore 16
# cannot read a newer pg_dump's archive). Taken from the official postgres:16 image with the libraries they link.
FROM postgres:16-bookworm AS pgclient
RUN set -e; mkdir -p /opt/pgclient/bin /opt/pgclient/lib; \
    for b in pg_dump pg_restore psql pg_isready; do cp /usr/lib/postgresql/16/bin/$b /opt/pgclient/bin/; done; \
    for b in /opt/pgclient/bin/*; do ldd "$b" | awk '$2 == "=>" && $3 ~ /^\// {print $3}'; done | sort -u \
      | grep -vE '/(libc|libm|libpthread|libdl|librt|libresolv|ld-linux[^/]*)\.so' \
      | while read -r lib; do cp -L "$lib" /opt/pgclient/lib/; done

FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev gcc \
    && rm -rf /var/lib/apt/lists/*

COPY --from=pgclient /opt/pgclient /opt/pgclient
RUN set -e; for b in pg_dump pg_restore psql pg_isready; do \
      printf '#!/bin/sh\nLD_LIBRARY_PATH=/opt/pgclient/lib exec /opt/pgclient/bin/%s "$@"\n' "$b" > "/usr/local/bin/$b"; \
      chmod 0755 "/usr/local/bin/$b"; \
    done; pg_dump --version

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
