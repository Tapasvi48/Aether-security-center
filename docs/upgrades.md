# Upgrades, rollback and secret rotation

Data, users and settings survive every upgrade: they live in Docker volumes (and, on a three-VM Vuln VM, in
`~/aether-sc/vm-vuln/data/`), and a VM keeps its installed `.env`. The default single VM: [Single VM](#single-vm).

## Image versions

| Image | Built from | Published by (GitHub Actions, once the repo exists) | Version file |
|---|---|---|---|
| `tapasvi11qwe/aether-scan` | `easm/Dockerfile` (target `console`) | `aether-scan-image.yml` | `easm/IMAGE_VERSION` |
| `tapasvi11qwe/aether-vuln` | `vuln/Dockerfile` | `security-center-images.yml` | `vuln/IMAGE_VERSION` |
| `tapasvi11qwe/aether-edr` | `edr/Dockerfile` | `security-center-images.yml` | `edr/IMAGE_VERSION` |

Publishing to Docker Hub: bump the version file and push to `main`; the workflow builds, smoke-tests and pushes
`:<version>` and `:latest`. Both workflows need the repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
(Settings -> Secrets and variables -> Actions). They can also be started by hand (Actions -> Run workflow).

**No Docker Hub needed:** `python3 scripts/sc.py build` builds all three on the laptop and tags each with `:latest`
and its own version (`easm/IMAGE_VERSION`, `vuln/IMAGE_VERSION`, `edr/IMAGE_VERSION`; the root `VERSION` only when a
module has no version file). `sc.py bundle` then takes the local images; Docker Hub is never contacted for an image
that is already on the laptop. `postgres:16-alpine` and `caddy:2-alpine` (the single VM's gateway) are stock images:
pulled once on the laptop, then carried in the bundle.

By default every `.env` uses `:latest`. To pin a version use `sc.py setup ... --tag <tag>` (the same tag for all three
images, which fits images built with `sc.py build --tag <tag>`), or edit `EASM_IMAGE` / `VULN_IMAGE` / `EDR_IMAGE` in
`deploy/laptop/.env`, and `EASM_IMAGE`, `VULN_IMAGE`, `EDR_IMAGE` in `deploy/out/vm-single/.env` (three VMs:
`EASM_IMAGE`, `VM_TAG` or `EDR_IMAGE` in `deploy/out/vm-*/.env`).

## Upgrade the laptop

```bash
cd ~/aether-security-center
git pull
python3 scripts/sc.py build                 # new images from the new code
python3 scripts/sc.py up laptop             # recreates the containers whose image changed
```

Or in one go: `python3 scripts/sc.py up laptop --build`. With images from Docker Hub instead of building:

```bash
docker compose -f deploy/laptop/docker-compose.yml --env-file deploy/laptop/.env pull
python3 scripts/sc.py up laptop
```

(The compose file only pulls an image that is missing, so a newer `:latest` needs the explicit `pull`.)

Re-run `python3 scripts/sc.py setup ...` (same arguments) after a `git pull` if the release notes say new settings were
added; it keeps your secrets.

## Single VM

The default deployment ([install-single-vm.md](install-single-vm.md)). Everything is in `~/aether-sc/vm-single/` on
the VM (compose project `aether-sc`); run the `docker compose` commands below in that folder (the `.env` there is read
automatically; prefix `sudo` if your user is not in the `docker` group).

### Upgrade (single VM)

Laptop:

```bash
cd ~/aether-security-center
git pull
python3 scripts/sc.py build             # new images (bundle --build / quick --build also rebuild every time)
python3 scripts/sc.py up laptop         # recreates the consoles whose image changed
python3 scripts/sc.py bundle single     # dist/vm-single-<date>/ with the existing deploy/out/vm-single/.env
```

VM, in the new bundle folder: `python3 sc.py load && python3 sc.py up`. `up` keeps `~/aether-sc/vm-single/.env`
(only the image names come from the bundle), and copies the new `docker-compose.yml` and `Caddyfile`. Volumes, users
and the portal database stay. Upgrade the VM before or together with the laptop (a newer Vuln database schema on the
laptop is refused by an older VM until it is upgraded).

`quick` also works for an upgrade, but it **rewrites** `deploy/laptop/.env` and `deploy/out/vm-single/.env` (the
secrets are reused): re-add anything you added there by hand, such as the HTTPS lines or `*_MIRROR_CA`.

Rollback: in the previous bundle folder on the VM, `python3 sc.py load && python3 sc.py up` (the Vuln caveat in
[Roll back a version](#roll-back-a-version) applies).

### Backup before an upgrade (single VM)

```bash
cd ~/aether-sc/vm-single
# portal users, EASM copy, EDR copy, Vuln files, the gateway's CA (HTTPS)
for v in aether-portal-data easm-mirror-data aether-edr-vm-data aether-gateway-data aether-vuln-vm-data; do
  docker run --rm --user 0:0 -v "$v":/data -v "$PWD":/backup --entrypoint sh \
    tapasvi11qwe/aether-scan:latest -c "tar czf /backup/$v.tgz -C /data ."
done
# Vuln database (custom format)
docker exec aether-vuln-db pg_dump -U vuln -Fc vuln_platform > vuln_platform.dump
```

(Use the `EASM_IMAGE` tag from `.env` if it is not `latest`: it is only used as a small shell with `tar`.)

### Roll back a push (single VM)

First stop the laptop from pushing again (`python3 scripts/sc.py down laptop`, or fix the data there), then on the VM:

```bash
cd ~/aether-sc/vm-single

# EASM (previous copies: /data/mirror-backups/previous.db newest, previous-2.db)
docker compose stop aether-easm
docker run --rm --user 0:0 -v easm-mirror-data:/data --entrypoint sh tapasvi11qwe/aether-scan:latest -c \
  'cd /data && mkdir -p mirror-backups/bad && mv easm.db* mirror-backups/bad/ && cp mirror-backups/previous.db easm.db'
docker compose start aether-easm

# EDR (previous-1.db newest .. previous-3.db)
docker compose stop aether-edr
docker run --rm --user 0:0 -v aether-edr-vm-data:/data --entrypoint sh tapasvi11qwe/aether-edr:latest -c \
  'cd /data && mkdir -p mirror-backups/bad && mv edr_assets.db* mirror-backups/bad/ && cp mirror-backups/previous-1.db edr_assets.db && chown 10001:10001 edr_assets.db'
docker compose start aether-edr

# Vuln (previous databases vuln_platform__prev_<time>, newest 2 kept)
docker compose exec vuln-db psql -U vuln -d postgres -c '\l vuln_platform*'      # find the name
docker compose stop aether-vuln
docker compose exec vuln-db psql -U vuln -d postgres \
  -c 'ALTER DATABASE vuln_platform RENAME TO vuln_platform__bad' \
  -c 'ALTER DATABASE "vuln_platform__prev_<time>" RENAME TO vuln_platform'
docker compose start aether-vuln
```

### Rotate secrets (single VM)

```bash
python3 scripts/sc.py setup --rotate --single-vm 10.0.0.11 --port 8080
python3 scripts/sc.py up laptop
```

Copy `deploy/out/vm-single/.env` over the `.env` in the VM's current bundle folder and run there
`python3 sc.py up --replace-env`; then on the laptop `python3 scripts/sc.py sync check`. The effects are those in the
table under [Rotate secrets](#rotate-secrets), with one exception for the database password: before
`--replace-env`, either keep the old `POSTGRES_PASSWORD` in the new `.env`, or change it in the database first:
`docker exec aether-vuln-db psql -U vuln -d postgres -c "ALTER USER vuln PASSWORD '<new value>'"`.

---

The sections below are written for the **three-VM** layout; the single-VM equivalents are above.

## Upgrade the VMs

1. On the laptop, after the images are up to date: `python3 scripts/sc.py bundle all` (or one VM:
   `bundle vm-vuln`).
2. Copy the new `dist/vm-<name>-<date>/` folder to its VM.
3. On the VM, in the new folder:
   ```bash
   python3 sc.py load
   python3 sc.py up
   ```
   `up` keeps the VM's installed `.env` (`~/aether-sc/vm-<name>/.env`) and only takes the new image names / tags from
   the bundle. Containers whose image changed are recreated; volumes, users and the portal database stay.

**Order:** run the **same version on the laptop and the VMs**. For Vuln, upgrade the **VM first** (or at the same
time): a laptop on a newer database schema has its pushes refused ("the laptop runs a newer database version") until
the VM runs the new image. Nothing breaks meanwhile; the VM just stops updating.

Keep the previous bundle folder on each VM until the new version has run for a while: it is your rollback.

### Before upgrading a VM: take a backup

Each VM's data is a copy of the laptop's, but its users and sign-in state are its own. A backup before an upgrade
takes a minute (run in any folder with free space):

```bash
# EASM VM: console data + portal users
docker run --rm --user 0:0 -v easm-mirror-data:/data -v "$PWD":/backup --entrypoint sh \
  tapasvi11qwe/aether-scan:latest -c 'tar czf /backup/easm-mirror-data.tgz -C /data .'
docker run --rm --user 0:0 -v aether-portal-data:/data -v "$PWD":/backup --entrypoint sh \
  tapasvi11qwe/aether-scan:latest -c 'tar czf /backup/aether-portal-data.tgz -C /data .'

# Vuln VM: the database (custom format) + the files folder
docker exec vulnmanagement-offline-db-1 pg_dump -U vuln -Fc vuln_platform > vuln_platform.dump
tar czf vuln-data.tgz -C ~/aether-sc/vm-vuln data

# EDR VM
docker run --rm --user 0:0 -v aether-edr-vm-data:/data -v "$PWD":/backup --entrypoint sh \
  tapasvi11qwe/aether-edr:latest -c 'tar czf /backup/aether-edr-vm-data.tgz -C /data .'
```

(Use the image tag you run if it is not `latest`. Restore a tar backup with the same command and
`tar xzf /backup/<file>.tgz -C /data` while the console is stopped.)

## Roll back a version

On the VM, from the **previous** bundle folder:

```bash
cd ~/vm-<name>-<older date>
python3 sc.py load
python3 sc.py up
```

On the laptop: check out the older commit (or set the older image tags in `deploy/laptop/.env`), `sc.py build`,
`sc.py up laptop`.

Caveat for Vuln: the console runs `alembic upgrade head` at start. If the newer version changed the database schema,
the older image cannot run on the upgraded database: restore the `pg_dump` backup you took before the upgrade
(`pg_restore`) or let the laptop (on the same older version) push a fresh copy into an empty database.

## Rolling back a push

When a push brought bad data to a VM, first stop the laptop from pushing again (`python3 scripts/sc.py down laptop`, or
fix the data on the laptop), then on the VM:

**EASM VM** (previous copies in `/data/mirror-backups/`: `previous.db` newest, `previous-2.db`):

```bash
cd ~/aether-sc/vm-easm
docker compose stop aether-easm
docker run --rm --user 0:0 -v easm-mirror-data:/data --entrypoint sh tapasvi11qwe/aether-scan:latest -c \
  'cd /data && mkdir -p mirror-backups/bad && mv easm.db* mirror-backups/bad/ && cp mirror-backups/previous.db easm.db'
docker compose start aether-easm
```

**EDR VM** (`/data/mirror-backups/previous-1.db` newest .. `previous-3.db`):

```bash
cd ~/aether-sc/vm-edr
docker compose stop aether-edr
docker run --rm --user 0:0 -v aether-edr-vm-data:/data --entrypoint sh tapasvi11qwe/aether-edr:latest -c \
  'cd /data && mkdir -p mirror-backups/bad && mv edr_assets.db* mirror-backups/bad/ && cp mirror-backups/previous-1.db edr_assets.db && chown 10001:10001 edr_assets.db'
docker compose start aether-edr
```

**Vuln VM** (previous databases `vuln_platform__prev_<time>`, newest 2 kept):

```bash
cd ~/aether-sc/vm-vuln
docker compose exec db psql -U vuln -d postgres -c '\l vuln_platform*'      # find the name
docker compose stop backend
docker compose exec db psql -U vuln -d postgres \
  -c 'ALTER DATABASE vuln_platform RENAME TO vuln_platform__bad' \
  -c 'ALTER DATABASE "vuln_platform__prev_<time>" RENAME TO vuln_platform'
docker compose start backend
```

The next push from the laptop replaces the VM's copy again.

## Rotate secrets

`deploy/secrets.env` holds every shared secret. To make new ones:

```bash
python3 scripts/sc.py setup --rotate --easm-vm 10.0.0.11 --vuln-vm 10.0.0.12 --edr-vm 10.0.0.13
python3 scripts/sc.py up laptop             # the laptop now uses the new mirror tokens
```

Then give every VM its new `.env`. You do not need new images: copy `deploy/out/vm-<name>/.env` over the `.env` in
the VM's existing bundle folder, and there run:

```bash
python3 sc.py up --replace-env
```

Finally, on the laptop: `python3 scripts/sc.py sync check`.

What a rotation changes, and what it does not:

| Secret | Effect of a new value |
|---|---|
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` | portal and consoles must change together (all on the VMs). Open console sessions stay until they end |
| `EASM_MIRROR_TOKEN`, `VULN_MIRROR_TOKEN`, `EDR_MIRROR_TOKEN` | laptop and VM must change together, or pushes fail with 401 |
| `EDR_VM_ADMIN_PASSWORD`, `LAPTOP_EDR_ADMIN_PASSWORD` | take effect at once (EDR Basic sign-in reads them from the environment) |
| `PORTAL_ADMIN_PASSWORD`, `EASM_VM_ADMIN_PASSWORD`, `LAPTOP_EASM_ADMIN_PASSWORD` | **no effect on existing users**: they only create the first admin of an empty database. Change those passwords in the portal / console, or use the portal's `--reset-admin` |
| `VM_POSTGRES_PASSWORD` (the Vuln VM's `POSTGRES_PASSWORD`) | **breaks the Vuln VM's database connection** if applied as is: PostgreSQL keeps the password it was created with. Either keep the old value in the VM's `.env`, or change it in the database first: `docker exec vulnmanagement-offline-db-1 psql -U vuln -d postgres -c "ALTER USER vuln PASSWORD '<new value>'"`, then `up --replace-env` |

Treat `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/out/` and `dist/` like passwords: they are git-ignored; do
not mail or share them.
