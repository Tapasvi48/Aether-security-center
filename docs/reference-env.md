# Environment variable reference

Every variable the five compose files read, per file and per service, with its default. Values go in the `.env` file
next to the compose file (`deploy/laptop/.env` on the laptop, `~/aether-sc/vm-single/.env` on the single VM,
`~/aether-sc/vm-<name>/.env` on one of three VMs). `sc.py setup`
writes all of them; this page is for checking and fine-tuning.

Rules for `.env`: one `KEY=value` per line, no quotes, no spaces around `=`, **never a `$`** (Compose reads it as a
variable), Unix line endings. "Fixed" below means the compose file sets the value itself; change the compose file only
if you know why.

"Written by setup" refers to `python3 scripts/sc.py setup`.

---

## sc.py itself

| Variable | Default | Meaning |
|---|---|---|
| `SC_HUB_USER` | `tapasvi11qwe` | Docker Hub user in the image names (`<user>/aether-scan`, `aether-vuln`, `aether-edr`) used by `setup`, `build`, `bundle` |
| `SC_HOME` | `~/aether-sc` | VM: the folder `sc.py up` installs into (`$SC_HOME/vm-single/`, `$SC_HOME/vm-<name>/`) |

## Shared `.env` keys (laptop)

| Key | Default | Written by setup | Used by |
|---|---|---|---|
| `EASM_IMAGE` | `tapasvi11qwe/aether-scan:latest` | yes | `aether-easm`, `aether-portal` |
| `VULN_IMAGE` | `tapasvi11qwe/aether-vuln:latest` | yes | `aether-vuln`, `vuln-data-perms` |
| `EDR_IMAGE` | `tapasvi11qwe/aether-edr:latest` | yes | `aether-edr` |
| `TZ` | `UTC` (setup: `Asia/Kolkata`) | yes | all |
| `BIND_ADDR` | `127.0.0.1` | yes (`127.0.0.1`) | every published port |
| `MIRROR_NAME` | `laptop` | yes (`--laptop-name`) | the name the VM banners show (`EASM_MIRROR_NAME`, `VULN_MIRROR_NAME`, `EDR_MIRROR_NAME`) |

---

## deploy/laptop/docker-compose.yml (project `aether-laptop`)

The laptop compose file sets no `*_BASE_PATH`, so each console uses its default prefix: `http://127.0.0.1:8770/easm/`,
`http://127.0.0.1:8080/vuln/`, `http://127.0.0.1:8765/edr/` (the root redirects there; paths without the prefix still
work). Set `EASM_BASE_PATH`, `VULN_BASE_PATH` or `EDR_BASE_PATH` to an empty value or `/` on a console to serve it at the
root again; for Vuln and EDR the web UI must then be built with the same value (Docker build args `VULN_BASE_PATH`,
`EDR_BASE_PATH`).

### aether-easm (port 8770)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_HOST_PORT` | (host port) | `8770` | host port for the console |
| | `EASM_PORT` | `8770` (fixed) | port inside the container |
| `EASM_ADMIN_USER` | same | `admin` | first admin of a new database |
| `EASM_ADMIN_PASSWORD` | same | empty (one-time password printed in the logs) | its password; only used when the database has no users. Setup: `LAPTOP_EASM_ADMIN_PASSWORD` |
| `EASM_COOKIE_SECURE` | same | `auto` | `1` / `0` / `auto` (Secure cookie when the request is HTTPS) |
| `EASM_OFFLINE` | same | `0` | `1`: no outside lookups (not for the laptop, which scans) |
| `EASM_MIRROR_URL` | same | empty | single VM: `http://<vm>:8080/easm` (setup `--single-vm`); three VMs: `http://10.0.0.11:8770` (from `--easm-vm`) |
| `EASM_MIRROR_TOKEN` | same | empty | push token (`aem_...`). URL + token set = push on |
| `EASM_MIRROR_CA` | same | empty | PEM of the CA that signed the VM's HTTPS certificate (file in `easm/certs/`, path `/certs/<file>`) |
| `EASM_MIRROR_INSECURE` | same | `0` | `1`: do not verify the VM's certificate (first test only) |
| `EASM_MIRROR_SECONDS` | same | `300` | push interval when data changed (minimum 30) |
| `MIRROR_NAME` | `EASM_MIRROR_NAME` | `laptop` | banner name on the VM |
| `PORTAL_EASM_SECRET` | `PORTAL_SECRET` | empty (portal sign-in off) | not written for the laptop by setup |
| `PORTAL_URL` | same | empty | portal address, if the laptop uses one |

Mounts: volume `easm-data` (name from `EASM_DATA_VOLUME`, default `easm-data`) at `/data`; `easm/certs` at `/certs`
(read-only; every `.crt` / `.pem` there is trusted). `cap_add: NET_RAW, NET_ADMIN`; `shm_size: 1gb`.

### vuln-db (PostgreSQL, not published)

| Variable | -> container | Default | Meaning |
|---|---|---|---|
| | `POSTGRES_USER` / `POSTGRES_DB` | `vuln` / `vuln_platform` (fixed) | |
| `POSTGRES_PASSWORD` | same | `vuln` (setup writes `vuln`) | database password; only applied when the volume is created |

Volume `vuln-db` (name from `VULN_DB_VOLUME`, default `aether-vuln-db`; setup sets `vulnmanagement_db_data` when it
finds that older volume).

### vuln-data-perms (one-shot)

Uses `VULN_IMAGE`; makes `/data/uploads`, `/data/easm`, `/data/mirror` and gives `/data` to uid 10001. No variables.

### aether-vuln (port 8080)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `VULN_HOST_PORT` | (host port) | `8080` | host port |
| `POSTGRES_PASSWORD` | in `DATABASE_URL` | `vuln` | `postgresql+psycopg://vuln:<pw>@vuln-db:5432/vuln_platform` (fixed form) |
| | `UPLOAD_DIR`, `EASM_DB_PATH`, `VULN_MIRROR_DIR` | `/data/uploads`, `/data/easm/easm.db`, `/data/mirror` (fixed) | |
| `PUBLIC_SSL_VERIFY` | same | `0` | `1`: verify TLS of public intel feeds (a value saved in the console's settings wins) |
| `OLLAMA_BASE_URL` | same | `http://host.docker.internal:11434` | AI features (Ollama on the laptop) |
| `NVD_API_KEY`, `VULNCHECK_API_KEY`, `GREYNOISE_API_KEY` | same | empty | intel feed keys |
| `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET` | same | empty | CrowdStrike API |
| `VULN_MIRROR_URL` | same | empty | single VM: `http://<vm>:8080/vuln`; three VMs: `http://10.0.0.12:8080` (from `--vuln-vm`) |
| `VULN_MIRROR_TOKEN` | same | empty | push token (`avm_...`) |
| `VULN_MIRROR_SECONDS` | same | `300` | push interval when changed (minimum 30; `0` = on demand only) |
| `VULN_MIRROR_CA` | same | empty | CA file (in `vuln/certs/`, path `/certs/<file>`) |
| `VULN_MIRROR_INSECURE` | same | empty | `1`: skip certificate check (first test only) |
| `MIRROR_NAME` | `VULN_MIRROR_NAME` | `laptop` | name of the source on the VM |
| `PORTAL_VULN_SECRET` | `PORTAL_SECRET` | empty | not written for the laptop by setup |
| `PORTAL_URL` | same | empty | |

Mounts: volume `vuln-data` (name `VULN_DATA_VOLUME`, default `aether-vuln-data`) at `/data`; `vuln/certs` at `/certs`.
Also read by the backend (not in the compose file, see `vuln/docs/sync.md`): `VULN_MIRROR_UPLOAD_TIMEOUT` (3600),
`VULN_PG_BIN`.

### aether-edr (port 8765)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EDR_HOST_PORT` | (host port) | `8765` | host port |
| `EDR_ADMIN_USER` | `APP_USERNAME` | empty | Basic sign-in user (setup: `admin`). Empty user and password = no sign-in at all |
| `EDR_ADMIN_PASSWORD` | `APP_PASSWORD` | empty | Basic sign-in password (setup: `LAPTOP_EDR_ADMIN_PASSWORD`) |
| `EDR_MIRROR_URL` | same | empty | single VM: `http://<vm>:8080/edr`; three VMs: `http://10.0.0.13:8765` (from `--edr-vm`) |
| `EDR_MIRROR_TOKEN` | same | empty | push token (`edm_...`) |
| `EDR_MIRROR_SECONDS` | same | `300` | push interval when changed (minimum 30) |
| `EDR_MIRROR_CA` | same | empty | CA file (in `easm/certs/`, which the laptop compose mounts at `/certs` for EDR too; path `/certs/<file>`) |
| `EDR_MIRROR_INSECURE` | same | empty | `1`: skip certificate check |
| `MIRROR_NAME` | `EDR_MIRROR_NAME` | `laptop` | banner name on the VM |
| `PORTAL_EDR_SECRET` | `PORTAL_SECRET` | empty | not written for the laptop by setup |
| `PORTAL_URL` | same | empty | |

Volume `edr-data` (name `EDR_DATA_VOLUME`, default `aether-edr-data`; setup sets `edr-automate_edr-data` when it finds
that older volume). Also read by the console: `EDR_SESSION_HOURS` (8), `EDR_IDLE_MINUTES` (60),
`EDR_MIRROR_UPLOAD_TIMEOUT` (3600).

### aether-portal (port 8700, only with `--profile portal`)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `PORTAL_HOST_PORT` | (host port) | `8700` | |
| | `PORTAL_PORT`, `PORTAL_DB_PATH` | `8700`, `/data/portal/portal.db` (fixed) | |
| `PORTAL_ADMIN_USER` | same | `admin` | first admin of a new portal |
| `PORTAL_ADMIN_PASSWORD` | same | empty | its password (setup writes it) |
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` | same | empty | not written for the laptop by setup |
| | `PORTAL_EASM_INTERNAL_URL` etc. | `http://aether-easm:8770`, `http://aether-vuln:8080`, `http://aether-edr:8765` (fixed) | revoke pushes inside the laptop's Docker network |

Volume `aether-portal-laptop-data`. Image: `EASM_IMAGE`.

---

## deploy/vm-single/docker-compose.yml (one VM, one port; project `aether-sc`)

The default deployment. Written by `sc.py setup --single-vm <vm>` / `sc.py quick --vm <vm>` into
`deploy/out/vm-single/.env`, installed on the VM as `~/aether-sc/vm-single/.env`. Every service has
`pull_policy: never` and `restart: unless-stopped`. Networks: `edge` (the published port) and `apps`
(`internal: true`: no route out of the VM).

### aether-gateway (the one published port)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `GATEWAY_IMAGE` | (image) | `caddy:2-alpine` | the gateway image (stock Caddy; the bundle carries it) |
| `BIND_ADDR` | (host address) | `0.0.0.0` | the address the port listens on |
| `SC_PORT` | (host port) | `8080` | **the one port** open on the VM (setup: `--port`) |
| `SC_LISTEN_PORT` | (container port) | `8080` | the port Caddy listens on inside the container; must match the port in `SC_SITE` |
| `SC_SITE` | same | `:8080` | Caddy's site address. `:8080` = plain HTTP on 8080. HTTPS: `https://<vm address>:8443` (the address browsers type) |
| `SC_TLS_HOST` | same | empty | HTTPS only: the VM address from `SC_SITE` (no scheme or port); browsers that reach the VM by IP send no TLS server name, so the gateway answers with this address's certificate. Setup writes it |
| `SC_CADDYFILE` | (mounted file) | `Caddyfile` | `Caddyfile` = plain HTTP; `Caddyfile.https` = HTTPS with a certificate from Caddy's own CA (no internet needed; browsers warn until the CA is trusted). `setup --scheme https` sets it |

HTTPS example: `SC_SITE=https://10.0.0.11:8443`, `SC_LISTEN_PORT=8443`, `SC_PORT=8443` (or the port the VPN opens),
`SC_CADDYFILE=Caddyfile.https` (all written by `setup --single-vm ... --scheme https`). See [install-single-vm.md](install-single-vm.md#https-option).
Mounts: `./Caddyfile` or `./Caddyfile.https` (read-only), volume `aether-gateway-data` at `/data` (Caddy's CA and certificates).

### aether-portal (internal, port 8700)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_IMAGE` | (image) | `tapasvi11qwe/aether-scan:latest` | the portal runs from the EASM image (`python -m portal`) |
| | `PORTAL_PORT`, `PORTAL_DB_PATH` | `8700`, `/data/portal/portal.db` (fixed) | |
| | `PORTAL_GATEWAY` | `1` (fixed) | tiles and `/api/portal/go/<module>` go to `/easm`, `/vuln`, `/edr` on the portal's own address; `PORTAL_<MOD>_URL` stays empty |
| | `PORTAL_TRUST_PROXY` | `1` (fixed) | the Origin check and the cookie Secure flag follow the gateway's `X-Forwarded-Host` / `X-Forwarded-Proto` |
| | `PORTAL_EASM_INTERNAL_URL`, `PORTAL_VULN_INTERNAL_URL`, `PORTAL_EDR_INTERNAL_URL` | `http://aether-easm:8770/easm`, `http://aether-vuln:8080/vuln`, `http://aether-edr:8765/edr` (fixed) | revoke pushes over the internal network |
| | `EASM_EGRESS_FILTER` | `0` (fixed) | |
| `PORTAL_ADMIN_USER` | same | `admin` | first admin of a new portal |
| `PORTAL_ADMIN_PASSWORD` | same | empty (one-time password in `docker logs aether-portal`) | setup writes it; only for a portal with no users |
| `PORTAL_COOKIE_SECURE` | same | `auto` | |
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` | same | empty | one per module, 32+ characters (setup writes them) |
| `TZ` | same | `UTC` (setup: `Asia/Kolkata`) | |
| | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | empty, empty, `*` (fixed) | |

Volume `aether-portal-data` (the same name the EASM VM's portal uses: users stay).

### aether-easm (internal, port 8770, read-only copy)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_IMAGE` | (image) | `tapasvi11qwe/aether-scan:latest` | |
| | `EASM_PORT`, `EASM_BASE_PATH` | `8770`, `/easm` (fixed) | served under `/easm` (and still without it) |
| | `EASM_ROLE`, `EASM_OFFLINE`, `EASM_EGRESS_FILTER` | `mirror`, `1`, `0` | read-only copy, no outside lookups; no DNS server (`dns: 127.0.0.1`) |
| `EASM_MODE` | (selects `normal-easm.yml`) | `sync` | `normal` = works on its own here (`EASM_ROLE` empty, scan capabilities, the `egress` network); set with `sc.py mode easm normal|sync` |
| `EASM_VM_OFFLINE` | `EASM_OFFLINE` (normal mode) | `1` | `0` lets EASM in normal mode scan what the VM can reach |
| | `EASM_TRUST_PROXY` | `172.16.0.0/12,192.168.0.0/16,10.0.0.0/8` (fixed) | believe `X-Forwarded-*` only from peers in these private ranges (the gateway on the Docker network) |
| | `EASM_MIRROR_USERS` | `vm` (fixed) | the VM keeps its own users |
| | `PORTAL_URL` | `/` (fixed) | the portal on the same address |
| `EASM_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `EASM_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `EASM_ADMIN_USER`, `EASM_ADMIN_PASSWORD` | same | `admin`, empty | break-glass admin of a new database (setup: `EASM_VM_ADMIN_PASSWORD`), at `/easm/?local=1` |
| `EASM_COOKIE_SECURE` | same | `auto` | |
| `PORTAL_EASM_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_EASM_SECRET` |
| `PORTAL_ONLY` | same | `1` | |

Volume `easm-mirror-data` (same name as the EASM VM's).

### vuln-db (PostgreSQL 16, internal)

| Variable (`.env`) | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | `vuln` | setup writes a random value (`VM_POSTGRES_PASSWORD`); only applied when the volume is created |
| `VULN_DB_VOLUME` | `aether-vuln-vm-db` | name of the database volume |

Container `aether-vuln-db`; user `vuln`, database `vuln_platform` (fixed).

### vuln-data-perms (one-shot) and aether-vuln (internal, port 8080)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `VULN_IMAGE` | (image) | `tapasvi11qwe/aether-vuln:latest` | full image name **with** tag (unlike the Vuln VM's compose file) |
| `POSTGRES_PASSWORD` | in `DATABASE_URL` | `vuln` | |
| | `VULN_BASE_PATH` | `/vuln` (fixed) | served under `/vuln` (and still without it); the UI in the image is built for the same prefix |
| | `OFFLINE_MODE`, `PUBLIC_INTEL_OFFLINE` | `1` (fixed) | no outbound connection from the backend |
| | `EASM_SCAN_MODE`, `UPLOAD_DIR`, `EASM_DB_PATH`, `VULN_MIRROR_DIR` | `local`, `/data/uploads`, `/data/easm/easm.db`, `/data/mirror` (fixed) | |
| | `FORWARDED_ALLOW_IPS` | `*` (fixed) | only the gateway can reach this container (internal network) |
| | `PORTAL_URL` | `/` (fixed) | |
| `VULN_MODE` | (selects `normal-vuln.yml`) | `sync` | `sync` = read-only copy of the laptop (`VULN_ROLE=mirror`); `normal` = works on its own here (`VULN_ROLE` empty, still offline). Set with `sc.py mode vuln normal|sync` |
| `VULN_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `VULN_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `PORTAL_VULN_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_VULN_SECRET` |
| `PORTAL_ONLY` | same | `1` | |
| `TZ` | same | `UTC` | |

Volume `aether-vuln-vm-data` at `/data`.

### aether-edr (internal, port 8765)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EDR_IMAGE` | (image) | `tapasvi11qwe/aether-edr:latest` | |
| | `EDR_BASE_PATH` | `/edr` (fixed) | served under `/edr` (and still without it); the UI in the image is built for the same prefix |
| | `FORWARDED_ALLOW_IPS` | `*` (fixed) | |
| | `PORTAL_URL` | `/` (fixed) | |
| `EDR_MODE` | (selects `normal-edr.yml`) | `sync` | `sync` = read-only copy of the laptop (`EDR_ROLE=mirror`); `normal` = works on its own here. Set with `sc.py mode edr normal|sync` |
| `EDR_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `EDR_MIRROR_MAX_MB` | same | `4096` | |
| `EDR_ADMIN_USER`, `EDR_ADMIN_PASSWORD` | `APP_USERNAME`, `APP_PASSWORD` | empty | break-glass Basic sign-in at `/edr/?local=1` (setup: `admin`, `EDR_VM_ADMIN_PASSWORD`) |
| `PORTAL_EDR_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_EDR_SECRET` |
| `PORTAL_ONLY` | same | `1` | |

Volume `aether-edr-vm-data` (same name as the EDR VM's).

---

## deploy/vm-easm/docker-compose.yml (project `aether-easm-vm`)

The sections from here on are the **three-VM** layout (later).

### aether-easm (port 8770, read-only mirror)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_IMAGE` | (image) | `tapasvi11qwe/aether-scan:latest` | `pull_policy: never` |
| `BIND_ADDR` | (host address) | `0.0.0.0` | |
| `EASM_HOST_PORT` | (host port) | `8770` | |
| | `EASM_PORT` | `8770` (fixed) | |
| | `EASM_ROLE` | `mirror` (fixed) | read-only copy: no scheduler, no scans, writes refused |
| | `EASM_OFFLINE` | `1` (fixed) | no outside lookups |
| | `EASM_EGRESS_FILTER` | `0` (fixed) | the DNS block list is not needed: the container has no DNS (`dns: 127.0.0.1`) and no route out |
| `EASM_MIRROR_TOKEN` | same | empty | the token the VM accepts (setup: `EASM_MIRROR_TOKEN`) |
| `EASM_MIRROR_USERS` | same | `vm` | `laptop`: take the laptop's user accounts on every push (signs everyone out at each push) |
| `EASM_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `EASM_ADMIN_USER` | same | `admin` | first admin of a new database (break-glass at `/?local=1`) |
| `EASM_ADMIN_PASSWORD` | same | empty | its password (setup: `EASM_VM_ADMIN_PASSWORD`); only for a database with no users |
| `EASM_COOKIE_SECURE` | same | `auto` | |
| `EASM_TRUST_PROXY` | same | `0` | `1` = trust `X-Forwarded-*` from any peer (a TLS proxy on the same host); or a comma-separated list of addresses / CIDR ranges to trust only those peers (the single VM uses `172.16.0.0/12,192.168.0.0/16,10.0.0.0/8`); `0` = trust none |
| `PORTAL_EASM_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_EASM_SECRET` |
| `PORTAL_URL` | same | empty (= this host, port 8700) | setup: `http://<easm-vm>:8700` |
| `PORTAL_ONLY` | same | `1` | sign-in page goes to the portal; `/?local=1` keeps the password form |

Volume `easm-mirror-data` (same name as the earlier `docker-compose.vm.yml`). Network `mirror` (IP masquerading off).

### aether-portal (port 8700)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `PORTAL_HOST_PORT` | (host port) | `8700` | |
| | `PORTAL_PORT`, `PORTAL_DB_PATH` | `8700`, `/data/portal/portal.db` (fixed) | |
| | `EASM_EGRESS_FILTER` | `0` (fixed) | |
| `PORTAL_ADMIN_USER` | same | `admin` | first admin of a new portal (admin in every module) |
| `PORTAL_ADMIN_PASSWORD` | same | empty (one-time password in `docker logs aether-portal`) | only for a portal with no users |
| `PORTAL_COOKIE_SECURE` | same | `auto` | |
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` | same | empty | one per module, 32+ characters; empty / short = "not set up" |
| `PORTAL_EASM_URL`, `PORTAL_VULN_URL`, `PORTAL_EDR_URL` | same, and also `PORTAL_<MOD>_INTERNAL_URL` | empty | each console's browser address (setup: `http://<vm>:8770` / `:8080` / `:8765`); the same value is used for revoke pushes |
| | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | empty, empty, `*` (fixed) | no proxy |

Volume `aether-portal-data` (same name as before). Network `portal` (normal; it must reach the other two VMs).

Also read by the portal (not in the compose file; add them to the service if needed): `PORTAL_HOST` (0.0.0.0),
`PORTAL_SESSION_HOURS` (8), `PORTAL_IDLE_MINUTES` (60), `PORTAL_TRUST_PROXY` (0), `PORTAL_LOGIN_MAX_FAILS` (5),
`PORTAL_LOGIN_MAX_FAILS_PER_IP` (20), `PORTAL_LOGIN_WINDOW_SECONDS` (900), `PORTAL_AUDIT_KEEP_DAYS` (365),
`PORTAL_FONT_DIR`.

---

## vuln/docker-compose.offline.yml (Vuln VM, project `vulnmanagement-offline`)

### db (PostgreSQL 16, internal network only)

| Variable (`.env`) | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | `vuln` | setup writes a random value (`VM_POSTGRES_PASSWORD`); only applied when the volume is created. `sc.py up` keeps `vuln` when it finds a database made earlier by `vmctl.py` |

Volume `db_data` (full name `vulnmanagement-offline_db_data`). Network `core` (`internal: true`).

### data-perms (one-shot)

Image `${VULN_IMAGE}:${VM_TAG}`; makes `data/uploads`, `data/easm`, `data/mirror`, `data/portal` and gives them to uid
10001. `./data` is the `data/` folder next to the compose file (`~/aether-sc/vm-vuln/data`).

### backend (port 8080)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `VULN_IMAGE` | (image) | `aether-vuln` | image name **without** tag (setup: `tapasvi11qwe/aether-vuln`) |
| `VM_TAG` | (image tag) | `offline` | tag (setup: `latest` or `--tag`) |
| `CONSOLE_PORT` | (host port) | `8080` | |
| `POSTGRES_PASSWORD` | in `DATABASE_URL` | `vuln` | |
| | `OFFLINE_MODE`, `PUBLIC_INTEL_OFFLINE` | `1` (fixed) | no outbound connection from the backend |
| | `EASM_SCAN_MODE` | `local` (fixed) | |
| | `UPLOAD_DIR`, `EASM_DB_PATH`, `VULN_MIRROR_DIR` | `/data/uploads`, `/data/easm/easm.db`, `/data/mirror` (fixed) | |
| `OFFLINE_ALLOW_HOSTS` | same | empty | hosts the backend may still reach (comma separated), e.g. an Ollama on the VM |
| `PORTAL_SECRET` | same | empty | = the portal's `PORTAL_VULN_SECRET` (setup writes it) |
| `PORTAL_URL` | same | empty (= this host, port 8700) | setup: `http://<easm-vm>:8700` |
| `PORTAL_ONLY` | same | empty | setup: `1` |
| `VULN_ROLE` | same | empty | `mirror`: read-only copy (setup writes it). Empty = an ordinary offline console |
| `VULN_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `VULN_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `VULN_MIRROR_KEEP` | same | `2` | previous databases kept after a switch |
| `FORWARDED_ALLOW_IPS` | same | `127.0.0.1` | trust `X-Forwarded-*` only from these addresses (a TLS proxy) |
| | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` | empty, `*` (fixed) | |

Networks `core` (internal) and `edge` (to publish the port).

### portal (optional, `--profile portal`, port 8700)

| Variable | Default | Meaning |
|---|---|---|
| `PORTAL_PORT` (`.env`) | `8700` | host port |
| `portal.env` file next to the compose file | absent | the portal's settings (`PORTAL_*_SECRET`, `PORTAL_*_URL`, `PORTAL_ADMIN_*`, ...); see [rbac.md](rbac.md#hosting-the-portal-on-another-vm-advanced-manual) |
| `PORTAL_DB_PATH` | `/data/portal/portal.db` (fixed) | in `./data/portal/` |

`COMPOSE_PROFILES=portal` in `.env` makes every `docker compose up -d` start it.

---

## deploy/vm-edr/docker-compose.yml (project `aether-edr-vm`)

### aether-edr (port 8765)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EDR_IMAGE` | (image) | `tapasvi11qwe/aether-edr:latest` | `pull_policy: never` |
| `BIND_ADDR` | (host address) | `0.0.0.0` | |
| `EDR_HOST_PORT` | (host port) | `8765` | |
| `EDR_ROLE` | same | `mirror` when the key is **absent**; empty when set to empty | `mirror` = read-only copy; `EDR_ROLE=` (empty) = standalone console, as before |
| `EDR_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `EDR_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `EDR_ADMIN_USER` | `APP_USERNAME` | empty | break-glass Basic user (setup: `admin`), at `/?local=1` |
| `EDR_ADMIN_PASSWORD` | `APP_PASSWORD` | empty | its password (setup: `EDR_VM_ADMIN_PASSWORD`) |
| `PORTAL_EDR_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_EDR_SECRET` |
| `PORTAL_URL` | same | empty (= this host, port 8700) | setup: `http://<easm-vm>:8700` |
| `PORTAL_ONLY` | same | `1` | |
| | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | empty, empty, `*` (fixed) | |

Volume `aether-edr-vm-data`. Network `mirror` (IP masquerading off).

---

## deploy/secrets.env (laptop only)

Made by `setup`, reused on every later run, replaced by `setup --rotate`.

| Key | Goes to |
|---|---|
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` | the portal (EASM VM) and each console's `PORTAL_SECRET` on the VMs |
| `EASM_MIRROR_TOKEN`, `VULN_MIRROR_TOKEN`, `EDR_MIRROR_TOKEN` | laptop `.env` and the matching VM `.env` |
| `PORTAL_ADMIN_PASSWORD` | single VM / EASM VM `.env` (and laptop `.env`) |
| `EASM_VM_ADMIN_PASSWORD` | single VM / EASM VM `EASM_ADMIN_PASSWORD` |
| `EDR_VM_ADMIN_PASSWORD` | single VM / EDR VM `EDR_ADMIN_PASSWORD` |
| `LAPTOP_EASM_ADMIN_PASSWORD`, `LAPTOP_EDR_ADMIN_PASSWORD` | laptop `EASM_ADMIN_PASSWORD`, `EDR_ADMIN_PASSWORD` |
| `VM_POSTGRES_PASSWORD` | single VM / Vuln VM `POSTGRES_PASSWORD` |
