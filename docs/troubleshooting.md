# Troubleshooting

Start with the helper; it finds most setup problems by itself:

```bash
python3 scripts/sc.py doctor        # laptop (in the repository folder): Docker, WSL folder, git, .env files, modules, topology
python3 scripts/sc.py modules       # laptop: each module and the VM it is placed on
python3 sc.py doctor                # VM (in the bundle folder or ~/aether-sc/<vm>/)
python3 sc.py status                # containers + health
python3 sc.py logs [service]        # recent logs
```

> This file is also copied into every VM bundle folder (under `docs/`). On a VM the gateway's port (8080 below) is
> the one in that VM's `.env` (`SC_PORT`). The portal is at `/` of the portal VM; each module is at `/<module>/` of
> the VM that hosts it. The container names are the same on every VM: `aether-gateway`, `aether-portal`,
> `aether-easm`, `aether-vuln`, `aether-vuln-db`, `aether-edr`.

## Quick table

| Symptom | Cause | Fix |
|---|---|---|
| `fatal: detected dubious ownership in repository` | the repo is on the Windows drive (`/mnt/c/...`) where WSL cannot match the owner | clone inside WSL (`cd ~ && git clone ...`), or once: `git config --global --add safe.directory <path>` |
| `docker: command not found` in WSL, or `Cannot connect to the Docker daemon` | Docker Desktop not running, or WSL integration off | start Docker Desktop; Settings -> Resources -> WSL integration -> switch on your distribution |
| `yaml: line N: did not find expected key`, `mapping values are not allowed here` | a compose file was pasted and lost its indentation, or has TAB characters | never paste compose files: use the files in the repository / bundle (`sc.py doctor` reports TABs) |
| A secret arrives empty or cut; `The "xyz" variable is not set. Defaulting to a blank string` | a value in `.env` contains `$` (Compose reads `$NAME` as a variable), or a secret was written as `$VAR` text | let `sc.py setup` write the files (it uses `[A-Za-z0-9_-]` only); never write `$` in `.env`. `sc.py doctor` points at the line |
| Passwords "wrong" although copied correctly; odd `\r` in logs | `.env` has Windows (CRLF) line endings | re-run `sc.py setup`, or `sed -i 's/\r$//' <file>`; edit `.env` with a Linux editor (nano) |
| `deploy/modules/ has problems:` | a `module.json` is invalid (bad id, missing field, two modules with the same base path, env prefix or service) | fix the file it names ([adding-a-module.md](adding-a-module.md#modulejson-annotated)); `sc.py modules` lists the problems as `!` lines |
| `unknown module 'x' in --vm ...` / `module x is placed twice` / `only ONE VM can host the sign-in portal` | the `--vm` list does not match the registry | list each module once, `portal` on one VM only; module ids: `sc.py modules` |
| `with several --vm give each VM its modules` | several `--vm` without `=module,...` | write each as `HOST[:PORT]=mod1,mod2` |
| Can't sign in to a console (wrong password, `Too many failed sign-ins`, account disabled) | forgotten password, an old data volume with an earlier admin password, or a lockout | `python3 scripts/sc.py status` shows each address and how it signs in; `python3 scripts/sc.py reset-login <easm\|vuln\|edr\|portal> [user]` prints a one-time password ([rbac.md](rbac.md#break-glass-when-the-portal-is-down-or-you-are-locked-out)) |
| `Bind for 127.0.0.1:8770 failed: port is already allocated` (laptop) | another program or an old container uses the port | stop the old stack (`docker ps`), or set `EASM_HOST_PORT` / `VULN_HOST_PORT` / `EDR_HOST_PORT` / `PORTAL_HOST_PORT` in `deploy/laptop/.env` |
| `Bind for 0.0.0.0:8080 failed: port is already allocated` (VM) | another stack on the VM still uses the port (for example the old Vuln VM console on 8080) | `docker compose down` in that stack's folder (no `-v`), or move the gateway with `SC_PORT` in `~/aether-sc/<vm>/.env` (better: re-run `setup` with `--vm HOST:PORT=...` so the laptop and the portal use the same port) |
| `sc.py up`: `containers of an earlier install use the same names` | an older stack (the old three-VM files, the old EDR-automate compose, `docker-compose.vm.yml`) still has `aether-easm`, `aether-portal`, `aether-edr`, ... | `docker compose down` in the folder it names (no `-v`), then `sc.py up` again |
| `Conflict. The container name "/aether-easm" is already in use` | the same, outside `sc.py` | the same |
| `sc.py up` waits, then "did not answer on port ... yet" | first start is slow (Vuln runs database migrations), or the container crashed | `sc.py logs <service>`; wait and run `sc.py status` |
| `bundle.json ... was made by an older sc.py` | a bundle from before the module registry, used with the new `sc.py` (or the other way round) | use the `sc.py` inside that bundle folder, or make a new bundle |
| `bundle vm-easm is the old three-VM layout` | the old bundle targets are gone | `setup --vm HOST=portal,easm --vm HOST2=vuln --vm HOST3=edr` (or the old `--easm-vm/--vuln-vm/--edr-vm` flags), then `bundle all` |
| `sc.py mode ...`: `<module> is not on this VM` | the module is placed on another VM | run it on that VM (`sc.py modules` on the laptop shows which) |
| `sc.py mode` on the laptop: `give the VM: ... --target <vm>` | several VMs; on the laptop `mode` only edits `deploy/out/<vm>/.env` (for tests) | run `python3 sc.py mode` on the VM itself |
| A module that was moved still runs on its old VM | the old VM did not get its new bundle | install the new bundle there: `up` removes the moved module's container (`--remove-orphans`); its volume stays |
| `sync check`: `the VM could not be reached` / timeout | wrong address, VM firewall, VPN down, Docker Desktop proxy | that module's VM port must be open from the laptop: `curl http://<vm>:8080/api/portal/health` (portal VM) or `curl -I http://<vm>:8080/` (other VMs: a 302); add the VMs to the proxy bypass |
| `sync check`: `HTTP 401 ... Sign in required` or `404 Not found` | the push reached the portal or a VM's 404, not the module: the `*_MIRROR_URL` lacks `/easm`, `/vuln` or `/edr`, or points at the wrong VM | re-run `sc.py setup --vm ...` (or `quick`), then `sc.py up laptop` |
| `sync check` says `not placed on a VM, or its push is off` | the module is on no VM, or `sc.py sync off` was used | `sc.py sync on <module>`, or place it with `setup --vm ...` |
| The Vuln or Prism page is blank or loads without styles | the image's web UI was built for another prefix (Docker build arg `VULN_BASE_PATH` / `EDR_BASE_PATH` other than `/vuln` / `/edr`) | rebuild with the defaults (`sc.py build`); Prism logs a warning at start when its UI's prefix differs from `EDR_BASE_PATH` |
| HTTPS: the laptop's push fails with a certificate error | the laptop does not trust that VM's Caddy CA | copy the CA from that VM's gateway and set the module's `*_MIRROR_CA` ([install-single-vm.md](install-single-vm.md#https-option)) |
| `HTTP 401: Invalid mirror token` | laptop and VM tokens differ (re-ran `setup --rotate`, or the VM kept an older `.env`) | put the matching `deploy/out/<vm>/.env` into the bundle folder and run `python3 sc.py up --replace-env` on that VM |
| `HTTP 409 ... not a mirror` / `not a read-only copy` | the module on the VM is in `normal` mode | `python3 sc.py mode <module> sync` on its VM, or stop the push: `sc.py sync off <module>` on the laptop |
| `HTTP 413` on push | the snapshot is bigger than the VM allows | raise `EASM_MIRROR_MAX_MB` / `VULN_MIRROR_MAX_MB` / `EDR_MIRROR_MAX_MB` in the VM's `.env`, then `python3 sc.py up` there |
| Vuln push: `the laptop runs a newer database version` | the VM runs an older image | upgrade the VM ([upgrades.md](upgrades.md)) |
| Vuln API answers `503 mirror_applying` | a push is switching databases (under a second) | nothing: the UI retries by itself |
| A portal tile says **not set up** | that module's `PORTAL_<MODULE>_SECRET` is missing or shorter than 32 characters on the portal VM | install the portal VM's newest bundle (`up` adds missing keys); `curl http://127.0.0.1:8080/api/portal/health` on the portal VM lists the configured modules |
| A module has no tile at all | it is not placed on any VM, or the portal VM has an older `modules.json` | `sc.py modules` on the laptop; bundle and install the portal VM again; `docker exec aether-portal python -m portal --list-modules` |
| The tile opens the wrong address | the portal VM's `modules.json` is older than the topology, or `PORTAL_<MODULE>_URL` is set by hand in its environment | install the portal VM's newest bundle |
| Module says "Sign-in through the portal failed: ticket expired" or "ticket issued in the future (check the clocks)" | the clocks of the portal VM and the module's VM differ by more than 30 s (or the click took over 60 s) | sync the VM clocks (NTP or `timedatectl set-time`) |
| "bad ticket signature" | the module's `PORTAL_SECRET` is not the portal's matching `PORTAL_<MODULE>_SECRET` | install `.env` files from one `setup` run on both VMs (see [upgrades.md](upgrades.md#rotate-secrets)) |
| "portal sign-in is not configured on this console" | the module's `PORTAL_SECRET` is empty or short | re-copy that VM's `.env` from `deploy/out/<vm>/` |
| "ticket already used" | the redirect was reloaded or opened twice | go back to the portal and click the tile again |
| User still in a module after an admin took access away | the revoke push could not reach that module's VM (firewall from the portal VM, or HTTPS with Caddy's own CA) | open that VM's port to the portal VM; the **Audit** page shows the `revoke push` results ([install-multi-vm.md](install-multi-vm.md#https-between-vms)) |
| Portal admin locked out / forgot password | | `docker exec aether-portal python -m portal --reset-admin admin` on the portal VM |
| Portal sign-in "Too many failed sign-ins" | rate limit (5 per user, 20 per address, 15 min) | wait, or `--reset-admin` |
| After moving the portal to another VM, the users are gone | the portal's users live in the volume `aether-portal-data` on the old portal VM | copy the volume ([install-multi-vm.md](install-multi-vm.md#copying-a-modules-volumes-by-hand)) |
| Vuln backend restarts: `password authentication failed for user "vuln"` | the database was created with another `POSTGRES_PASSWORD` (an older offline VM, a copied volume, or `--rotate` + `--replace-env`) | put the database's value in the VM's `.env` as `POSTGRES_PASSWORD`, or `ALTER USER vuln PASSWORD ...` ([upgrades.md](upgrades.md#rotate-secrets)) |
| `sc.py load`: `images.tar.gz is damaged (sha256 ...)` | the copy to the VM was cut short | copy the bundle folder again |
| `sc.py bundle` / `quick`: pulling fails / `not found` | the image is neither on the laptop nor on Docker Hub (not published yet) | add `--build` (`quick --build`, `bundle all --build`), or `python3 scripts/sc.py build` first |
| `sc.py up laptop` fails to pull an added module's image (e.g. `aether-hello`) | every module in `deploy/modules/` runs on the laptop; its image was never built | `python3 scripts/sc.py build <module>` |
| `sc.py bundle`: `deploy/out/<vm>/.env is missing` or `deploy/topology.json is missing` | `setup` was not run on this checkout | `python3 scripts/sc.py setup --vm ...` |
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

From the laptop (and on the VM itself with `127.0.0.1`), per VM:

```bash
curl -s http://<portal-vm>:8080/api/portal/health     # portal: "gateway":true, configured modules
curl -s http://<vm>:8080/easm/api/easm/health         # EASM: "role":"mirror", last_snapshot_at
curl -s http://<vm>:8080/vuln/api/health              # Vuln: "offline_mode":true
curl -s http://<vm>:8080/edr/api/auth/config          # Prism
curl -sI http://<other-vm>:8080/                      # a VM without the portal: 302 to the portal VM
```

From the portal VM (the sign-out push path), to each other VM:

```bash
curl -s http://<vm2>:8080/vuln/api/health
curl -s http://<vm2>:8080/edr/api/auth/config
```

If `curl` works on the VM itself (`127.0.0.1`) but not from elsewhere, it is the firewall or routing between them.

## Where to look

| Question | Command |
|---|---|
| Which module is on which VM? | laptop: `python3 scripts/sc.py modules`; VM: `python3 sc.py mode` (lists the modules on that VM) |
| What did the last push do? | laptop: `python3 scripts/sc.py sync status`; VM: see [sync.md](sync.md#commands) |
| Gateway access log | `docker logs aether-gateway` on that VM |
| Which modules does the portal offer, and which are set up? | `docker exec aether-portal python -m portal --list-modules`; `curl -s http://127.0.0.1:8080/api/portal/health` on the portal VM; also printed at portal start: `docker logs aether-portal` |
| Which compose files does a VM use? | `grep COMPOSE_FILE ~/aether-sc/<vm>/.env` |
| Who signed in / who changed a role? | portal -> **Audit** page |
| Is the Vuln console really offline? | `curl -s http://127.0.0.1:8080/vuln/api/health` on its VM: `"offline_mode": true` |
| Did anything try to go out from the Vuln console? | `docker logs aether-vuln 2>&1 \| grep -i "offline mode: refused"` |

Product-specific troubleshooting: `easm/docs/vm-mirror.md`, `vuln/docs/sync.md`, `vuln/docs/offline-vm.md`,
`edr/docs/security-center.md`, `edr/docs/deployment.md`.
