# syntax=docker/dockerfile:1
# EDR asset console (Aether Security Center). Build from the REPOSITORY ROOT:
#   docker build -f edr/Dockerfile -t tapasvi11qwe/aether-edr .
# The image also carries the Security Center portal (portal/), so a VM can run it with `python -m portal` (port 8700).
# edr/Dockerfile.dockerignore (read by BuildKit instead of the root .dockerignore) sends only edr/ and portal/.
# URL prefix (Security Center one-port gateway: http://<vm>:8080/edr/): --build-arg EDR_BASE_PATH=/edr (the default);
# "" = the console at the root. The UI is built for it and the server runs with the same value; without the prefix the
# console still answers on its own port 8765 ("/" redirects to "/edr/").
ARG EDR_BASE_PATH=/edr

# ---- 1. build the Next.js UI (static export) ----
# static files are identical on every platform, so build them once on the native builder
FROM --platform=$BUILDPLATFORM node:22-alpine AS ui
ARG EDR_BASE_PATH
WORKDIR /ui
ENV NEXT_TELEMETRY_DISABLED=1 \
    EDR_BASE_PATH=${EDR_BASE_PATH}
COPY edr/frontend/package.json edr/frontend/package-lock.json ./
# Optional, behind a TLS-inspecting proxy: its root CA for the BUILD only, never stored in the image:
#   docker build --secret id=build_ca,src=/path/to/proxy-root-ca.crt -f edr/Dockerfile .
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; \
    npm ci --no-audit --no-fund
COPY edr/frontend/ ./
RUN npm run build

# ---- 2. runtime: FastAPI + SQLite, serves the API and the built UI ----
FROM python:3.12-slim
ARG EDR_BASE_PATH
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EDR_BASE_PATH=${EDR_BASE_PATH} \
    DB_PATH=/data/edr_assets.db \
    HOST=0.0.0.0 \
    PORT=8765
WORKDIR /app
COPY edr/requirements.txt .
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    pip install --no-cache-dir -r requirements.txt
COPY edr/app/ app/
# the Security Center portal (stdlib + fastapi + uvicorn, already installed): docker run ... python -m portal
COPY portal/ portal/
COPY --from=ui /ui/out frontend/out
RUN useradd --system --uid 10001 edr && mkdir -p /data && chown edr:edr /data
USER edr
# database, sign-in sessions (edr_auth.db), API credentials and uploads live here - mount a volume to keep them
VOLUME ["/data"]
EXPOSE 8765
# /api/auth/config answers without a sign-in in every mode (open, Basic, portal), so the check works behind any of them;
# asked under the prefix (as the gateway does), so a broken prefix setup shows as unhealthy
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}{(\"/\"+os.environ.get(\"EDR_BASE_PATH\",\"\").strip(\"/\")).rstrip(\"/\")}/api/auth/config', timeout=4)" || exit 1
CMD ["sh", "-c", "exec uvicorn app.main:app --host \"$HOST\" --port \"$PORT\" --proxy-headers"]
