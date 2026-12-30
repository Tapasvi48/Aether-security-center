# Environment variable reference

Every variable the compose files read, per file and per service, with its default. `sc.py setup` writes all of them;
this page is for checking and fine-tuning.

| Where | Compose files (merged in this order) | `.env` |
|---|---|---|
| laptop | `deploy/base/laptop-base.yml`, `deploy/modules/<each module>/laptop.yml`, `deploy/laptop/generated.yml` (project `aether-laptop`, project directory `deploy/laptop/`) | `deploy/laptop/.env` |
| each VM | `vm-base.yml`, `portal.yml` (portal VM), `<module>.vm.yml` per module on the VM, `generated.yml`, then `<module>.normal.yml` per module in normal mode (project `aether-sc`) | `~/aether-sc/<vm>/.env`, installed from the bundle's copy of `deploy/out/<vm>/.env` |

On a VM the files are copies of `deploy/base/*.yml` and `deploy/modules/<module>/vm.yml` / `normal.yml`;
`generated.yml`, the Caddyfiles and `modules.json` are written by `sc.py` from the topology.

Rules for `.env`: one `KEY=value` per line, no quotes, no spaces around `=`, **never a `$`** (Compose reads it as a
variable), Unix line endings. "Fixed" below means the compose file sets the value itself; change the module's
compose fragment in `deploy/modules/<module>/` only if you know why (the next bundle copies it again).

---

## sc.py itself

| Variable | Default | Meaning |
|---|---|---|
| `SC_HUB_USER` | `tapasvi11qwe` | Docker Hub user that `{hub}` in a module's `image.repo` stands for (`<user>/aether-scan`, `aether-vuln`, `aether-edr`), used by `setup`, `build`, `bundle` |
| `SC_HOME` | `~/aether-sc` | VM: the folder `sc.py up` installs into (`$SC_HOME/<vm>/`) |

## What `sc.py` writes and keeps

| File | Written by | Kept on later runs |
|---|---|---|
| `deploy/secrets.env` | `setup` (once) | every value; `--rotate` replaces them |
| `deploy/laptop/.env` | `setup` | keys you added by hand; the keys `setup` manages are written again (this also turns a push stopped with `sync off` back on) |
| `deploy/out/<vm>/.env` | `setup` | keys you added by hand; keys `sc.py` writes for modules no longer on this VM are dropped |
| `~/aether-sc/<vm>/.env` (VM) | `up` (first install: the bundle's `.env`) | **everything**, except the keys the topology owns, which every new bundle refreshes: the VM's image keys (`EASM_IMAGE`, `VULN_IMAGE`, `EDR_IMAGE`, ... of its modules, and on the portal VM the EASM image the portal runs from) and `SC_PORT`, `SC_LISTEN_PORT`, `SC_SITE`, `SC_CADDYFILE`, `SC_TLS_HOST`, `PORTAL_URL`. Keys the old file lacks are added. `up --replace-env` takes the bundle's file as a whole |
| `COMPOSE_FILE` in `~/aether-sc/<vm>/.env` | `up` and `mode` | rewritten each time: this VM's compose files joined with `:` (for example `vm-base.yml:portal.yml:easm.vm.yml:generated.yml`), plus `<module>.normal.yml` for each module in normal mode. Lets a plain `docker compose ...` in the install folder use the same files as `sc.py` |

---

## Laptop

### Shared keys

| Key | Default | Written by setup | Used by |
|---|---|---|---|
| `EASM_IMAGE` | `tapasvi11qwe/aether-scan:latest` | yes | `aether-easm`, `aether-portal` |
| `VULN_IMAGE` | `tapasvi11qwe/aether-vuln:latest` | yes | `aether-vuln`, `vuln-data-perms` |
| `EDR_IMAGE` | `tapasvi11qwe/aether-edr:latest` | yes | `aether-edr` |
| `<module image.env>` | from the module's `image.repo` | yes | an added module (for example `HELLO_IMAGE=aether-hello:latest`) |
| `TZ` | `UTC` (setup: `Asia/Kolkata`) | yes | all |
| `BIND_ADDR` | `127.0.0.1` | yes (`127.0.0.1`) | every published port |
| `MIRROR_NAME` | `laptop` | yes (`--laptop-name`) | the name the VM banners show (`EASM_MIRROR_NAME`, `VULN_MIRROR_NAME`, `EDR_MIRROR_NAME`) |

Each console uses its default prefix on the laptop: `http://127.0.0.1:8770/easm/`, `http://127.0.0.1:8080/vuln/`,
`http://127.0.0.1:8765/edr/` (the root redirects there; paths without the prefix still work). Set `EASM_BASE_PATH`,
`VULN_BASE_PATH` or `EDR_BASE_PATH` to an empty value or `/` on a console to serve it at the root again; for Vuln and
Prism the web UI must then be built with the same value (Docker build args `VULN_BASE_PATH`, `EDR_BASE_PATH`).

### aether-easm (`deploy/modules/easm/laptop.yml`, port 8770)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_HOST_PORT` | (host port) | `8770` | host port for the console |
| | `EASM_PORT` | `8770` (fixed) | port inside the container |
| `EASM_ADMIN_USER` | same | `admin` | first admin of a new database |
| `EASM_ADMIN_PASSWORD` | same | empty (one-time password printed in the logs) | its password; only used when the database has no users. Setup: `LAPTOP_EASM_ADMIN_PASSWORD` |
| `EASM_COOKIE_SECURE` | same | `auto` | `1` / `0` / `auto` (Secure cookie when the request is HTTPS) |
| `EASM_OFFLINE` | same | `0` | `1`: no outside lookups (not for the laptop, which scans) |
| `EASM_MIRROR_URL` | same | empty | the EASM VM's gateway + `/easm`, e.g. `http://10.0.0.11:8080/easm` (setup, from the topology); empty = EASM is on no VM |
| `EASM_MIRROR_TOKEN` | same | empty | push token (`aem_...`). URL + token set = push on |
| `EASM_MIRROR_CA` | same | empty | PEM of the CA that signed the VM's HTTPS certificate (file in `easm/certs/`, path `/certs/<file>`) |
| `EASM_MIRROR_INSECURE` | same | `0` | `1`: do not verify the VM's certificate (first test only) |
| `EASM_MIRROR_SECONDS` | same | `300` | push interval when data changed (minimum 30) |
| `EASM_MIRROR_URL_OFF` | (not passed) | absent | set by `sc.py sync off easm`: the URL while the push is off |
| `MIRROR_NAME` | `EASM_MIRROR_NAME` | `laptop` | banner name on the VM |
| `PORTAL_EASM_SECRET` | `PORTAL_SECRET` | empty (portal sign-in off) | not written for the laptop by setup ([rbac.md](rbac.md#the-laptop)) |
| `PORTAL_URL` | same | empty | portal address, if the laptop uses one |

Mounts: volume `easm-data` (name from `EASM_DATA_VOLUME`, default `easm-data`) at `/data`; `easm/certs` at `/certs`
(read-only; every `.crt` / `.pem` there is trusted). `cap_add: NET_RAW, NET_ADMIN`; `shm_size: 1gb`.

### vuln-db (`deploy/modules/vuln/laptop.yml`, PostgreSQL, not published)

| Variable | -> container | Default | Meaning |
|---|---|---|---|
| | `POSTGRES_USER` / `POSTGRES_DB` | `vuln` / `vuln_platform` (fixed) | |
| `POSTGRES_PASSWORD` | same | `vuln` (setup writes `vuln`) | database password; only applied when the volume is created |

Volume `vuln-db` (name from `VULN_DB_VOLUME`, default `aether-vuln-db`; setup sets `vulnmanagement_db_data` when it
finds that older volume).

### vuln-data-perms (one-shot)

Uses `VULN_IMAGE`; makes `/data/uploads`, `/data/easm`, `/data/mirror` and gives `/data` to uid 10001. No variables.

### aether-vuln (`deploy/modules/vuln/laptop.yml`, port 8080)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `VULN_HOST_PORT` | (host port) | `8080` | host port |
| `POSTGRES_PASSWORD` | in `DATABASE_URL` | `vuln` | `postgresql+psycopg://vuln:<pw>@vuln-db:5432/vuln_platform` (fixed form) |
| | `UPLOAD_DIR`, `EASM_DB_PATH`, `VULN_MIRROR_DIR` | `/data/uploads`, `/data/easm/easm.db`, `/data/mirror` (fixed) | |
| `PUBLIC_SSL_VERIFY` | same | `0` | `1`: verify TLS of public intel feeds (a value saved in the console's settings wins) |
| `OLLAMA_BASE_URL` | same | `http://host.docker.internal:11434` | AI features (Ollama on the laptop) |
| `NVD_API_KEY`, `VULNCHECK_API_KEY`, `GREYNOISE_API_KEY` | same | empty | intel feed keys |
| `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET` | same | empty | CrowdStrike API |
| `VULN_MIRROR_URL` | same | empty | the Vuln VM's gateway + `/vuln`, e.g. `http://10.0.0.12:8080/vuln` (setup, from the topology) |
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

### aether-edr (`deploy/modules/edr/laptop.yml`, Aether Prism, port 8765)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EDR_HOST_PORT` | (host port) | `8765` | host port |
| `EDR_ADMIN_USER` | `APP_USERNAME` | empty | Basic sign-in user (setup: `admin`). Empty user and password = no sign-in at all |
| `EDR_ADMIN_PASSWORD` | `APP_PASSWORD` | empty | Basic sign-in password (setup: `LAPTOP_EDR_ADMIN_PASSWORD`) |
| `EDR_MIRROR_URL` | same | empty | Prism's VM gateway + `/edr`, e.g. `http://10.0.0.12:8080/edr` (setup, from the topology) |
| `EDR_MIRROR_TOKEN` | same | empty | push token (`edm_...`) |
| `EDR_MIRROR_SECONDS` | same | `300` | push interval when changed (minimum 30) |
| `EDR_MIRROR_CA` | same | empty | CA file (in `easm/certs/`, which the laptop compose mounts at `/certs` for Prism too; path `/certs/<file>`) |
| `EDR_MIRROR_INSECURE` | same | empty | `1`: skip certificate check |
| `MIRROR_NAME` | `EDR_MIRROR_NAME` | `laptop` | banner name on the VM |
| `PORTAL_EDR_SECRET` | `PORTAL_SECRET` | empty | not written for the laptop by setup |
| `PORTAL_URL` | same | empty | |

Volume `edr-data` (name `EDR_DATA_VOLUME`, default `aether-edr-data`; setup sets `edr-automate_edr-data` when it finds
that older volume). Also read by the console: `EDR_SESSION_HOURS` (8), `EDR_IDLE_MINUTES` (60),
`EDR_MIRROR_UPLOAD_TIMEOUT` (3600).

### aether-portal (`deploy/base/laptop-base.yml`, port 8700, only with `--profile portal`)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `PORTAL_HOST_PORT` | (host port) | `8700` | |
| | `PORTAL_PORT`, `PORTAL_DB_PATH`, `SC_MODULES_FILE` | `8700`, `/data/portal/portal.db`, `/etc/aether/modules.json` = `deploy/laptop/modules.json` (fixed) | |
| `PORTAL_ADMIN_USER` | same | `admin` | first admin of a new portal |
| `PORTAL_ADMIN_PASSWORD` | same | empty | its password (setup writes it) |
| `PORTAL_<MODULE>_SECRET` | same (`generated.yml`) | empty | not written for the laptop by setup |
| `<MODULE>_HOST_PORT` | `PORTAL_<MODULE>_URL` (`generated.yml`) | `http://127.0.0.1:<module's laptop port>` | where the browser opens each laptop console |
| | `PORTAL_<MODULE>_INTERNAL_URL` (`generated.yml`) | `http://aether-easm:8770`, `http://aether-vuln:8080`, `http://aether-edr:8765`, ... | revoke pushes inside the laptop's Docker network |

Volume `aether-portal-laptop-data`. Image: `EASM_IMAGE`.

---

## VM

Written by `sc.py setup` into `deploy/out/<vm>/.env` from the topology, installed on the VM as
`~/aether-sc/<vm>/.env`. Every service has `pull_policy: never` and `restart: unless-stopped`. Networks: `apps`
(`internal: true`: no route out of the VM), `edge` (the gateway's published port), `egress` (the portal when the
modules sit on more than one VM; EASM and Prism in normal mode).

### Topology keys (every VM)

| Key | Example | Meaning |
|---|---|---|
| `SC_PORT`, `SC_LISTEN_PORT`, `SC_SITE`, `SC_CADDYFILE`, `SC_TLS_HOST` | see the gateway below | refreshed from every new bundle |
| `PORTAL_URL` | `/` (portal VM), `http://10.0.0.11:8080` (other VMs) | where the modules on this VM send a signed-out browser; refreshed from every new bundle |
| `PORTAL_ONLY` | `1` | the modules' sign-in pages send people to the portal (`?local=1` keeps the password form) |
| `EASM_MODE`, `VULN_MODE`, `EDR_MODE` | `sync` | each module's mode on this VM: `sync` = read-only copy of the laptop; `normal` = works on its own (adds `<module>.normal.yml`). Set with `sc.py mode <module> sync|normal`; kept by `up` |
| `TZ` | `Asia/Kolkata` | every container |

### aether-gateway (`vm-base.yml`, the one published port)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `GATEWAY_IMAGE` | (image) | `caddy:2-alpine` | the gateway image (stock Caddy; the bundle carries it) |
| `BIND_ADDR` | (host address) | `0.0.0.0` | the address the port listens on |
| `SC_PORT` | (host port) | `8080` | **the one port** open on this VM (`--vm HOST:PORT` or `--port`) |
| `SC_LISTEN_PORT` | (container port) | `8080` | the port Caddy listens on inside the container; must match the port in `SC_SITE` |
| `SC_SITE` | same | `:8080` | Caddy's site address. `:8080` = plain HTTP on 8080. HTTPS: `https://<vm address>:<port>` (the address browsers type) |
| `SC_TLS_HOST` | same | empty | HTTPS only: the VM address from `SC_SITE` (no scheme or port); browsers that reach the VM by IP send no TLS server name, so the gateway answers with this address's certificate |
| `SC_CADDYFILE` | (mounted file) | `Caddyfile` | `Caddyfile` = plain HTTP; `Caddyfile.https` = HTTPS with a certificate from Caddy's own CA. Setup sets it for an `https://` VM |

Both Caddyfiles are generated per VM: a `/<base>` route per module on the VM; on the portal VM everything else goes to
the portal, on other VMs `/` redirects to the portal VM and anything else is 404. Mounts: `./Caddyfile` or
`./Caddyfile.https` (read-only), volume `aether-gateway-data` at `/data` (Caddy's CA and certificates).

### aether-portal (`portal.yml` + `generated.yml`, portal VM only, internal port 8700)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_IMAGE` | (image) | `tapasvi11qwe/aether-scan:latest` | the portal runs from the EASM image (`python -m portal`) |
| | `PORTAL_PORT`, `PORTAL_DB_PATH` | `8700`, `/data/portal/portal.db` (fixed) | |
| | `SC_MODULES_FILE` | `/etc/aether/modules.json` (fixed; the bundle's `modules.json`, read-only) | the module list: names, icons, roles, SSO paths, addresses |
| | `PORTAL_GATEWAY`, `PORTAL_TRUST_PROXY` | `1`, `1` (fixed) | a module on this VM opens at `/<base>` on the same address; the Origin check and the cookie Secure flag follow the gateway's `X-Forwarded-*` |
| `PORTAL_<MODULE>_SECRET` | same (`generated.yml`) | empty | one per placed module, 32+ characters (setup writes them); empty / short = "not set up" |
| | `PORTAL_<MODULE>_URL` (`generated.yml`) | only for a module on another VM: `http://<its VM>:<port>/<base>` | the browser address of that module |
| | `PORTAL_<MODULE>_INTERNAL_URL` (`generated.yml`) | same VM: `http://<service>:<port>/<base>`; other VM: as the URL above | where the revoke push goes |
| | `EASM_EGRESS_FILTER` | `0` (fixed) | |
| `PORTAL_ADMIN_USER` | same | `admin` | first admin of a new portal |
| `PORTAL_ADMIN_PASSWORD` | same | empty (one-time password in `docker logs aether-portal`) | setup writes it; only for a portal with no users |
| `PORTAL_COOKIE_SECURE` | same | `auto` | |
| | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | empty, empty, `*` (fixed) | |

Volume `aether-portal-data` (the same name every earlier portal used: users stay). Also read by the portal (not in the
compose file): `PORTAL_HOST` (0.0.0.0), `PORTAL_SESSION_HOURS` (8), `PORTAL_IDLE_MINUTES` (60),
`PORTAL_LOGIN_MAX_FAILS` (5), `PORTAL_LOGIN_MAX_FAILS_PER_IP` (20), `PORTAL_LOGIN_WINDOW_SECONDS` (900),
`PORTAL_AUDIT_KEEP_DAYS` (365), `PORTAL_FONT_DIR`.

### aether-easm (`easm.vm.yml`, internal port 8770)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_IMAGE` | (image) | `tapasvi11qwe/aether-scan:latest` | |
| | `EASM_PORT`, `EASM_BASE_PATH` | `8770`, `/easm` (fixed) | served under `/easm` (and still without it) |
| | `EASM_ROLE`, `EASM_OFFLINE`, `EASM_EGRESS_FILTER` | `mirror`, `1`, `0` | read-only copy, no outside lookups; no DNS server (`dns: 127.0.0.1`) |
| `EASM_MODE` | (selects `easm.normal.yml`) | `sync` | `normal` = works on its own here (`EASM_ROLE` empty, scan capabilities, the `egress` network) |
| `EASM_VM_OFFLINE` | `EASM_OFFLINE` (normal mode) | `1` | `0` lets EASM in normal mode scan what the VM can reach |
| | `EASM_TRUST_PROXY` | `172.16.0.0/12,192.168.0.0/16,10.0.0.0/8` (fixed) | believe `X-Forwarded-*` only from peers in these private ranges (the gateway on the Docker network) |
| | `EASM_MIRROR_USERS` | `vm` (fixed) | the VM keeps its own users |
| `EASM_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `EASM_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `EASM_ADMIN_USER`, `EASM_ADMIN_PASSWORD` | same | `admin`, empty | break-glass admin of a new database (setup: `EASM_VM_ADMIN_PASSWORD`), at `/easm/?local=1` |
| `EASM_COOKIE_SECURE` | same | `auto` | |
| `PORTAL_EASM_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_EASM_SECRET` |
| `PORTAL_URL` | same | `/` | see the topology keys |
| `PORTAL_ONLY` | same | `1` | |

Volume `easm-mirror-data`.

### vuln-db (`vuln.vm.yml`, PostgreSQL 16, internal)

| Variable (`.env`) | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | `vuln` | setup writes a random value (`VM_POSTGRES_PASSWORD`); only applied when the volume is created. An install that picks up an older offline database keeps that database's password |
| `VULN_DB_VOLUME` | `aether-vuln-vm-db` | name of the database volume (set to `vulnmanagement-offline_db_data` when `up` finds that older volume on a first install) |

Container `aether-vuln-db`; user `vuln`, database `vuln_platform` (fixed).

### vuln-data-perms (one-shot) and aether-vuln (`vuln.vm.yml`, internal port 8080)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `VULN_IMAGE` | (image) | `tapasvi11qwe/aether-vuln:latest` | full image name **with** tag |
| `POSTGRES_PASSWORD` | in `DATABASE_URL` | `vuln` | |
| | `VULN_BASE_PATH` | `/vuln` (fixed) | served under `/vuln` (and still without it); the UI in the image is built for the same prefix |
| | `OFFLINE_MODE`, `PUBLIC_INTEL_OFFLINE` | `1` (fixed) | no outbound connection from the backend, in both modes |
| | `VULN_ROLE` | `mirror` (fixed in `vuln.vm.yml`; `vuln.normal.yml` clears it) | |
| | `EASM_SCAN_MODE`, `UPLOAD_DIR`, `EASM_DB_PATH`, `VULN_MIRROR_DIR` | `local`, `/data/uploads`, `/data/easm/easm.db`, `/data/mirror` (fixed) | |
| | `FORWARDED_ALLOW_IPS` | `*` (fixed) | only the gateway can reach this container (internal network) |
| `VULN_MODE` | (selects `vuln.normal.yml`) | `sync` | `sync` = read-only copy of the laptop; `normal` = works on its own here (still offline) |
| `VULN_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `VULN_MIRROR_MAX_MB` | same | `4096` | largest accepted push |
| `PORTAL_VULN_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_VULN_SECRET` |
| `PORTAL_URL` | same | `/` | see the topology keys |
| `PORTAL_ONLY` | same | `1` | |
| `TZ` | same | `UTC` | |

Volume `aether-vuln-vm-data` at `/data`.

### aether-edr (`edr.vm.yml`, Aether Prism, internal port 8765)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EDR_IMAGE` | (image) | `tapasvi11qwe/aether-edr:latest` | |
| | `EDR_BASE_PATH` | `/edr` (fixed) | served under `/edr` (and still without it); the UI in the image is built for the same prefix |
| | `EDR_ROLE` | `mirror` (fixed in `edr.vm.yml`; `edr.normal.yml` clears it) | |
| | `FORWARDED_ALLOW_IPS` | `*` (fixed) | |
| `EDR_MODE` | (selects `edr.normal.yml`) | `sync` | `sync` = read-only copy of the laptop; `normal` = works on its own here (and joins `egress`) |
| `EDR_MIRROR_TOKEN` | same | empty | the token the VM accepts |
| `EDR_MIRROR_MAX_MB` | same | `4096` | |
| `EDR_ADMIN_USER`, `EDR_ADMIN_PASSWORD` | `APP_USERNAME`, `APP_PASSWORD` | empty | break-glass Basic sign-in at `/edr/?local=1` (setup: `admin`, `EDR_VM_ADMIN_PASSWORD`) |
| `PORTAL_EDR_SECRET` | `PORTAL_SECRET` | empty | = the portal's `PORTAL_EDR_SECRET` |
| `PORTAL_URL` | same | `/` | see the topology keys |
| `PORTAL_ONLY` | same | `1` | |

Volume `aether-edr-vm-data`.

### A module you added

Its `<module>.vm.yml` reads what you put there; `sc.py` writes into the VM's `.env`: its image key (`image.env`, e.g.
`HELLO_IMAGE`), `PORTAL_<PREFIX>_SECRET`, the sync token and mode key when it has sync, and its `vm.env` keys. On the
laptop: the image key, its `laptop.env` keys, the push URL and token when it has sync, and `<PREFIX>_HOST_PORT` is
read with the module's default port. See [adding-a-module.md](adding-a-module.md).

---

## deploy/secrets.env (laptop only)

Made by `setup`, reused on every later run, replaced by `setup --rotate`. The names follow the registry, so a module
you add gets its own lines.

| Key | Goes to |
|---|---|
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` (`PORTAL_<PREFIX>_SECRET` per module) | the portal VM's `.env` (every placed module) and the module's own VM `.env`, where the container reads it as `PORTAL_SECRET` |
| `EASM_MIRROR_TOKEN`, `VULN_MIRROR_TOKEN`, `EDR_MIRROR_TOKEN` | laptop `.env` and the `.env` of the module's VM |
| `PORTAL_ADMIN_PASSWORD` | the portal VM's `.env` (and the laptop's, for the optional laptop portal) |
| `EASM_VM_ADMIN_PASSWORD` | `EASM_ADMIN_PASSWORD` on EASM's VM |
| `EDR_VM_ADMIN_PASSWORD` | `EDR_ADMIN_PASSWORD` on Prism's VM |
| `LAPTOP_EASM_ADMIN_PASSWORD`, `LAPTOP_EDR_ADMIN_PASSWORD` | laptop `EASM_ADMIN_PASSWORD`, `EDR_ADMIN_PASSWORD` |
| `VM_POSTGRES_PASSWORD` | `POSTGRES_PASSWORD` on VulnManagement's VM |

---

## Legacy compose files

These files are kept for installs made before the module registry. `sc.py` no longer uses them; their own header
comments list their variables, and earlier versions of this page (git history) have the full tables.

| File | Was | Now |
|---|---|---|
| `deploy/vm-single/docker-compose.yml`, `Caddyfile`, `Caddyfile.https`, `normal-*.yml` | the one-VM install | generated per VM from `deploy/base/` + `deploy/modules/` (same project, container and volume names: installs upgrade in place) |
| `deploy/laptop/docker-compose.yml` | the laptop's three consoles | `deploy/base/laptop-base.yml` + each module's `laptop.yml` (same names) |
| `deploy/vm-easm/docker-compose.yml` (project `aether-easm-vm`), `vuln/docker-compose.offline.yml` (project `vulnmanagement-offline`), `deploy/vm-edr/docker-compose.yml` (project `aether-edr-vm`) | the three-VM layout (ports 8770 + 8700, 8080, 8765) | gateway VMs from `--vm ...` ([install-multi-vm.md](install-multi-vm.md#earlier-three-vm-installs-legacy)) |
