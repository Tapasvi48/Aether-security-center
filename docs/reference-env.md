# Environment variable reference

Every variable the four compose files read, per file and per service, with its default. Values go in the `.env` file
next to the compose file (`deploy/laptop/.env` on the laptop, `~/aether-sc/vm-<name>/.env` on a VM). `sc.py setup`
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
| `SC_HOME` | `~/aether-sc` | VM: the folder `sc.py up` installs into (`$SC_HOME/vm-<name>/`) |

## Shared `.env` keys (laptop)

| Key | Default | Written by setup | Used by |
|---|---|---|---|
| `EASM_IMAGE` | `tapasvi11qwe/aether-scan:latest` | yes | `aether-easm` |
| `VULN_IMAGE` | `tapasvi11qwe/aether-vuln:latest` | yes | `aether-vuln`, `vuln-data-perms` |
| `EDR_IMAGE` | `tapasvi11qwe/aether-edr:latest` | yes | `aether-edr`, `aether-portal` |
| `TZ` | `UTC` (setup: `Asia/Kolkata`) | yes | all |
| `BIND_ADDR` | `127.0.0.1` | yes (`127.0.0.1`) | every published port |
| `MIRROR_NAME` | `laptop` | yes (`--laptop-name`) | the name the VM banners show (`EASM_MIRROR_NAME`, `VULN_MIRROR_NAME`, `EDR_MIRROR_NAME`) |

---

## deploy/laptop/docker-compose.yml (project `aether-laptop`)

### aether-easm (port 8770)

| Variable (`.env`) | -> container | Default | Meaning |
|---|---|---|---|
| `EASM_HOST_PORT` | (host port) | `8770` | host port for the console |
| | `EASM_PORT` | `8770` (fixed) | port inside the container |
| `EASM_ADMIN_USER` | same | `admin` | first admin of a new database |
| `EASM_ADMIN_PASSWORD` | same | empty (one-time password printed in the logs) | its password; only used when the database has no users. Setup: `LAPTOP_EASM_ADMIN_PASSWORD` |
| `EASM_COOKIE_SECURE` | same | `auto` | `1` / `0` / `auto` (Secure cookie when the request is HTTPS) |
| `EASM_OFFLINE` | same | `0` | `1`: no outside lookups (not for the laptop, which scans) |
| `EASM_MIRROR_URL` | same | empty | the EASM VM, e.g. `http://10.0.0.11:8770`. Setup: from `--easm-vm` |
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
| `VULN_MIRROR_URL` | same | empty | the Vuln VM, e.g. `http://10.0.0.12:8080`. Setup: from `--vuln-vm` |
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
| `EDR_MIRROR_URL` | same | empty | the EDR VM, e.g. `http://10.0.0.13:8765`. Setup: from `--edr-vm` |
| `EDR_MIRROR_TOKEN` | same | empty | push token (`edm_...`) |
| `EDR_MIRROR_SECONDS` | same | `300` | push interval when changed (minimum 30) |
| `EDR_MIRROR_CA` | same | empty | CA file path inside the container (the laptop compose mounts no `/certs` for EDR) |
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

Volume `aether-portal-laptop-data`. Image: `EDR_IMAGE`.

---

## deploy/vm-easm/docker-compose.yml (project `aether-easm-vm`)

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
| `EASM_TRUST_PROXY` | same | `0` | `1` behind a TLS proxy on the same host (trust `X-Forwarded-*`) |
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
| `PORTAL_ADMIN_PASSWORD` | EASM VM `.env` (and laptop `.env`) |
| `EASM_VM_ADMIN_PASSWORD` | EASM VM `EASM_ADMIN_PASSWORD` |
| `EDR_VM_ADMIN_PASSWORD` | EDR VM `EDR_ADMIN_PASSWORD` |
| `LAPTOP_EASM_ADMIN_PASSWORD`, `LAPTOP_EDR_ADMIN_PASSWORD` | laptop `EASM_ADMIN_PASSWORD`, `EDR_ADMIN_PASSWORD` |
| `VM_POSTGRES_PASSWORD` | Vuln VM `POSTGRES_PASSWORD` |
