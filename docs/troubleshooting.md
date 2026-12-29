# Troubleshooting

Start with the helper; it finds most setup problems by itself:

```bash
python3 scripts/sc.py doctor        # laptop (in the repository folder)
python3 sc.py doctor                # VM (in the bundle folder)
python3 sc.py status                # containers + health
python3 sc.py logs [service]        # recent logs
```

> This file is also copied into every VM bundle folder. On the **single VM** (the default) every address below is on
> the one port: the portal at `http://<vm>:8080/`, the consoles at `/easm/`, `/vuln/`, `/edr/`, and the containers are
> `aether-gateway`, `aether-portal`, `aether-easm`, `aether-vuln`, `aether-vuln-db`, `aether-edr`.

## Quick table

| Symptom | Cause | Fix |
|---|---|---|
| `fatal: detected dubious ownership in repository` | the repo is on the Windows drive (`/mnt/c/...`) where WSL cannot match the owner | clone inside WSL (`cd ~ && git clone ...`), or once: `git config --global --add safe.directory <path>` |
| `docker: command not found` in WSL, or `Cannot connect to the Docker daemon` | Docker Desktop not running, or WSL integration off | start Docker Desktop; Settings -> Resources -> WSL integration -> switch on your distribution |
| `yaml: line N: did not find expected key`, `mapping values are not allowed here` | a compose file was pasted and lost its indentation, or has TAB characters | never paste compose files: use the files in the repository / bundle (`sc.py doctor` reports TABs) |
| A secret arrives empty or cut; `The "xyz" variable is not set. Defaulting to a blank string` | a value in `.env` contains `$` (Compose reads `$NAME` as a variable), or a secret was written as `$VAR` text | let `sc.py setup` write the files (it uses `[A-Za-z0-9_-]` only); never write `$` in `.env`. `sc.py doctor` points at the line |
| Passwords "wrong" although copied correctly; odd `\r` in logs | `.env` has Windows (CRLF) line endings | re-run `sc.py setup`, or `sed -i 's/\r$//' <file>`; edit `.env` with a Linux editor (nano) |
| `Bind for 127.0.0.1:8770 failed: port is already allocated` | another program or an old container uses the port | stop the old stack (`docker ps`), or set `EASM_HOST_PORT` / `VULN_HOST_PORT` / `EDR_HOST_PORT` / `PORTAL_HOST_PORT` in `.env` (Vuln VM: `CONSOLE_PORT`) |
| `Conflict. The container name "/aether-easm" is already in use` | an older stack (old EDR-automate compose, old `docker-compose.vm.yml`) still has that container | `docker compose down` in the old folder (no `-v`), then `sc.py up` again |
| `sc.py up` waits, then "did not answer on port ... yet" | first start is slow (Vuln runs database migrations), or the container crashed | `sc.py logs <service>`; wait and run `sc.py status` |
| `sync check`: `the VM could not be reached` / timeout | wrong address, VM firewall, VPN down, Docker Desktop proxy | single VM: the one port (8080) must be open on the VM and through the VPN, `curl http://<vm>:8080/api/portal/health` from the laptop; three VMs: open 8770 / 8080 / 8765; add the VM to the proxy bypass |
| Single VM: `sync check` answers `HTTP 401 ... Sign in required` | the push reached the portal, not the console: the `*_MIRROR_URL` in `deploy/laptop/.env` lacks `/easm`, `/vuln` or `/edr` | re-run `sc.py setup --single-vm <vm>` (or `quick`), then `sc.py up laptop` |
| Single VM: `Bind for 0.0.0.0:8080 failed: port is already allocated` | another stack on the VM still uses the port (for example the older Vuln VM console on 8080) | `docker compose down` in that stack's folder (no `-v`), or move the gateway with `SC_PORT` in `~/aether-sc/vm-single/.env` (the laptop's `*_MIRROR_URL`s must use the same port) |
| Single VM: the Vuln or EDR page is blank or loads without styles | the image's web UI was built for another prefix (Docker build arg `VULN_BASE_PATH` / `EDR_BASE_PATH` other than `/vuln` / `/edr`) | rebuild with the defaults (`sc.py build`); the EDR console logs a warning at start when its UI's prefix differs from `EDR_BASE_PATH` |
| Single VM, HTTPS: the laptop's push fails with a certificate error | the laptop does not trust Caddy's own CA | copy the CA from the gateway and set `*_MIRROR_CA` ([install-single-vm.md](install-single-vm.md#https-option)) |
| `HTTP 401: Invalid mirror token` | laptop and VM tokens differ (re-ran `setup --rotate`, or the VM kept an older `.env`) | put the matching `deploy/out/vm-<name>/.env` into the bundle folder and run `python3 sc.py up --replace-env` on the VM |
| `HTTP 409 ... not a mirror` / `not a read-only copy` | the VM console is not in mirror role | the VM's `.env` must have `VULN_ROLE=mirror` / `EDR_ROLE=mirror` (EASM: set by the compose file) |
| `HTTP 413` on push | the snapshot is bigger than the VM allows | raise `EASM_MIRROR_MAX_MB` / `VULN_MIRROR_MAX_MB` / `EDR_MIRROR_MAX_MB` in the VM's `.env` |
| Vuln push: `the laptop runs a newer database version` | the VM runs an older image | upgrade the VM ([upgrades.md](upgrades.md)) |
| Vuln VM API answers `503 mirror_applying` | a push is switching databases (under a second) | nothing: the UI retries by itself |
| A portal tile says **not set up** | that module's `PORTAL_<MOD>_SECRET` is missing or shorter than 32 characters on the portal | re-copy the VM's `.env` from `deploy/out/vm-single/.env` (three VMs: `deploy/out/vm-easm/.env`); `curl http://127.0.0.1:8080/api/portal/health` (three VMs: `:8700`) shows which modules are set up |
| Portal sends the browser to the wrong address | `PORTAL_<MOD>_URL` empty or wrong | `sc.py setup` with the right `--easm-vm/--vuln-vm/--edr-vm`, re-copy the EASM VM's `.env` |
| Console says "Sign-in through the portal failed: ticket expired" or "ticket issued in the future (check the clocks)" | clocks of the portal's VM and the console's VM differ by more than 30 s (or the click took over 60 s) | sync the VM clocks (NTP or `timedatectl set-time`) |
| "bad ticket signature" | the console's `PORTAL_SECRET` is not the portal's matching `PORTAL_<MOD>_SECRET` | copy the VM `.env` files from one `setup` run |
| "portal sign-in is not configured on this console" | the console's `PORTAL_SECRET` is empty or short | re-copy that VM's `.env` from `deploy/out/` |
| "ticket already used" | the redirect was reloaded or opened twice | go back to the portal and click the tile again |
| User still in a console after an admin took access away | the revoke push could not reach that VM (firewall from the EASM VM) | open the console's port to the EASM VM; the audit log shows `revoke push` results |
| Portal admin locked out / forgot password | | `docker exec aether-portal python -m portal --reset-admin admin` on the VM that runs the portal |
| Portal sign-in "Too many failed sign-ins" | rate limit (5 per user, 20 per address, 15 min) | wait, or `--reset-admin` |
| Vuln VM backend restarts: `password authentication failed for user "vuln"` | the database was created with another `POSTGRES_PASSWORD` (a password you set yourself on the old VM, or `--rotate` + `--replace-env`) | set the database's value in `~/aether-sc/vm-vuln/.env`, or `ALTER USER vuln PASSWORD ...` ([upgrades.md](upgrades.md#rotate-secrets)). `sc.py up` keeps `vuln` for a database made by `vmctl.py` on its own |
| Vuln: `... is not writable by uid 10001` | the data folder belongs to another user | `sudo chown -R 10001:10001 ~/aether-sc/vm-vuln/data` (the compose file's `data-perms` step normally does it) |
| `sc.py load`: `images.tar.gz is damaged (sha256 ...)` | the copy to the VM was cut short | copy the bundle folder again |
| `sc.py bundle` / `quick`: pulling fails / `not found` | the image is neither on the laptop nor on Docker Hub (not published yet) | add `--build` (`quick --build`, `bundle single --build`), or `python3 scripts/sc.py build` first |
| After `git pull` + `quick --build` the VM still runs the old code | `--build` only builds images that are **missing**; `:latest` from the last build is reused | `python3 scripts/sc.py build` first (rebuilds and re-tags), then `bundle single` |
| `sc.py bundle`: `deploy/out/vm-*/.env is missing` | `setup` was not run on this checkout | `python3 scripts/sc.py setup ...` |
| EASM scans on Windows find no open ports | Docker Desktop has no raw SYN sockets | EASM Settings: TCP scan method `auto` or `connect` |
| Build fails with certificate errors (npm / pip) | a TLS-inspecting proxy | `python3 scripts/sc.py build --ca /path/to/root-ca.crt` |

## Windows + WSL details

- Work **inside WSL**: open Ubuntu, `cd ~/aether-security-center`. Paths like `C:\Users\...` are `/mnt/c/Users/...`
  there, but keep the repository in `~`.
- Edit `.env` files with `nano` in WSL, not Notepad (Notepad may add CRLF endings or a BOM).
- Browsers on Windows open the laptop consoles at `http://127.0.0.1:8770` etc.; Docker Desktop forwards the ports.
- `python3` is the WSL Python. Windows' own Python also works for `sc.py`, but run everything from WSL to keep one
  toolchain.

## VM reachability checks

Single VM, from the laptop (and on the VM itself with `127.0.0.1`):

```bash
curl -s http://<vm>:8080/api/portal/health          # portal: "gateway":true, configured modules
curl -s http://<vm>:8080/easm/api/easm/health       # EASM: "role":"mirror", last_snapshot_at
curl -s http://<vm>:8080/vuln/api/health            # Vuln: "offline_mode":true
curl -s http://<vm>:8080/edr/api/auth/config        # EDR
```

Three VMs, from the laptop:

```bash
curl -s http://<easm-vm>:8770/api/easm/health
curl -s http://<easm-vm>:8700/api/portal/health
curl -s http://<vuln-vm>:8080/api/health
curl -s http://<edr-vm>:8765/api/auth/config
```

From the EASM VM (the portal's revoke path):

```bash
curl -s http://<vuln-vm>:8080/api/health
curl -s http://<edr-vm>:8765/api/auth/config
```

If `curl` works on the VM itself (`127.0.0.1`) but not from the laptop, it is the firewall or routing between them.

## Where to look

| Question | Command |
|---|---|
| What did the last push do? | laptop: `python3 scripts/sc.py sync status`; VM: see [sync.md](sync.md#commands) |
| Gateway access log (single VM) | `docker logs aether-gateway` |
| Which modules does the portal consider set up? | `curl -s http://127.0.0.1:8080/api/portal/health` on the single VM (`:8700` on the EASM VM); also printed at portal start: `docker logs aether-portal` |
| Who signed in / who changed a role? | portal -> **Audit** page |
| Is the Vuln console really offline? | `curl -s http://127.0.0.1:8080/vuln/api/health` on the single VM (`http://127.0.0.1:8080/api/health` on the Vuln VM): `"offline_mode": true` |
| Did anything try to go out from the Vuln console? | `docker logs aether-vuln 2>&1 \| grep -i "offline mode: refused"` (Vuln VM: `vulnmanagement-offline-backend-1`) |

Product-specific troubleshooting: `easm/docs/vm-mirror.md`, `vuln/docs/sync.md`, `vuln/docs/offline-vm.md`,
`edr/docs/security-center.md`, `edr/docs/deployment.md`.
