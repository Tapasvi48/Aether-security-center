# Upgrades, rollback and secret rotation

Data, users and settings survive every upgrade: they live in Docker volumes, and each VM keeps its installed `.env`
(`~/aether-sc/<vm>/.env`). Everything below works the same for one VM (`vm-single`) and for several (`vm1`, `vm2`,
...); run the VM commands on each VM, in its install folder `~/aether-sc/<vm>/` unless said otherwise. Plain
`docker compose` works there (the `.env` holds `COMPOSE_FILE`); prefix `sudo` if your user is not in the `docker`
group.

## Image versions

| Image | Built from | Published by (GitHub Actions, once the repo exists) | Version file |
|---|---|---|---|
| `tapasvi11qwe/aether-scan` (EASM + portal) | `easm/Dockerfile` (target `console`) | `aether-scan-image.yml` | `easm/IMAGE_VERSION` |
| `tapasvi11qwe/aether-vuln` | `vuln/Dockerfile` | `security-center-images.yml` | `vuln/IMAGE_VERSION` |
| `tapasvi11qwe/aether-edr` (Aether Prism) | `edr/Dockerfile` | `security-center-images.yml` | `edr/IMAGE_VERSION` |
| a module you added | its `module.json` `image` | (your own) | its `image.version_file` |

Publishing to Docker Hub: bump the version file and push to `main`; the workflow builds, smoke-tests and pushes
`:<version>` and `:latest`. Both workflows need the repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
(Settings -> Secrets and variables -> Actions). They can also be started by hand (Actions -> Run workflow).

**No Docker Hub needed:** `python3 scripts/sc.py build [module|all]` builds on the laptop and tags each image with
`:latest` and its own version (the root `VERSION` only when a module has no version file). `sc.py bundle --build`
always rebuilds the images each VM needs; without `--build`, `bundle` takes the local images and pulls only what is
missing. `postgres:16-alpine` and `caddy:2-alpine` (every VM's gateway) are stock images: pulled once on the laptop,
then carried in the bundles.

By default every `.env` uses `:latest`. To pin a version use `sc.py setup ... --tag <tag>` (the same tag for every
image, which fits images built with `sc.py build --tag <tag>`), or edit the image keys (`EASM_IMAGE`, `VULN_IMAGE`,
`EDR_IMAGE`, ...) in `deploy/laptop/.env` and `deploy/out/<vm>/.env`. On a VM the image keys are refreshed from each
new bundle.

## Upgrade the laptop

```bash
cd ~/aether-security-center
git pull
python3 scripts/sc.py build                 # new images from the new code
python3 scripts/sc.py up laptop             # recreates the containers whose image changed
```

Or in one go: `python3 scripts/sc.py up laptop --build`. With images from Docker Hub instead of building:

```bash
docker pull tapasvi11qwe/aether-scan:latest && docker pull tapasvi11qwe/aether-vuln:latest && docker pull tapasvi11qwe/aether-edr:latest
python3 scripts/sc.py up laptop
```

(The laptop compose files only pull an image that is missing, so a newer `:latest` needs the explicit pull.)

Re-run `python3 scripts/sc.py setup` (without `--vm` it reuses `deploy/topology.json`) after a `git pull` if the
release notes say new settings were added: it keeps your secrets and the keys you added by hand.

## Upgrade the VMs

Laptop, once the images are up to date:

```bash
python3 scripts/sc.py bundle all --build    # one new folder per VM; or one VM: bundle vm2 --build (single VM: bundle single)
```

On each VM, in its new folder:

```bash
python3 sc.py load
python3 sc.py up
```

`up` keeps the installed `~/aether-sc/<vm>/.env` (hand edits and each module's mode). From the new bundle it takes only
the keys the topology owns:

- the image keys of the modules on that VM (and on the portal VM the EASM image, which the portal runs from);
- `SC_PORT`, `SC_LISTEN_PORT`, `SC_SITE`, `SC_CADDYFILE`, `SC_TLS_HOST`, `PORTAL_URL`.

Keys the old file lacks (for example the secret of a module that is new on that VM) are added. The output lists the
keys taken, added, and kept-but-different. `python3 sc.py up --replace-env` takes the bundle's `.env` as a whole
instead (hand edits are lost and every mode goes back to `sync`). `up` also replaces the compose files, Caddyfiles and
`modules.json`, recreates the containers whose image or settings changed, and removes the containers of modules no
longer placed on that VM (`--remove-orphans`; their volumes stay).

**Order:** run the **same version on the laptop and the VMs**. For VulnManagement, upgrade its **VM first** (or at the
same time): a laptop on a newer database schema has its pushes refused ("the laptop runs a newer database version")
until the VM runs the new image. Nothing breaks meanwhile; the VM just stops updating. With several VMs, upgrade the
portal VM together with the others: it holds the module list.

Keep the previous bundle folder on each VM until the new version has run for a while: it is your rollback.

### Before upgrading a VM: take a backup

Each VM's data in `sync` mode is a copy of the laptop's, but its users and sign-in state are its own, and a module in
`normal` mode has only this copy. A backup takes a minute. Run it in any folder with free space; the loop skips
volumes that are not on this VM. `caddy:2-alpine` (on every VM, the gateway image) is only used as a small shell with
`tar`:

```bash
for v in aether-portal-data easm-mirror-data aether-edr-vm-data aether-vuln-vm-data aether-gateway-data; do
  docker volume inspect "$v" >/dev/null 2>&1 || continue
  docker run --rm --user 0:0 --entrypoint sh -v "$v":/data -v "$PWD":/backup caddy:2-alpine \
    -c "tar czf /backup/$v.tgz -C /data ."
done
# VulnManagement's database (custom format), on the VM that hosts it
docker exec aether-vuln-db pg_dump -U vuln -Fc vuln_platform > vuln_platform.dump
```

To restore a tar backup, stop the module and run the same command with
`find /data -mindepth 1 -delete && tar xzf /backup/<volume>.tgz -C /data`. Add the volumes of any module you added.

## Roll back a version

On the VM, from the **previous** bundle folder:

```bash
cd ~/vm2-<older date>
python3 sc.py load
python3 sc.py up
```

On the laptop: check out the older commit (or set the older image tags in `deploy/laptop/.env`), `sc.py build`,
`sc.py up laptop`.

Caveat for VulnManagement: the console runs `alembic upgrade head` at start. If the newer version changed the database
schema, the older image cannot run on the upgraded database: restore the `pg_dump` backup you took before the upgrade
(`pg_restore`) or let the laptop (on the same older version) push a fresh copy into an empty database.

## Roll back a push

When a push brought bad data to a module, first stop the laptop from pushing again
(`python3 scripts/sc.py sync off <module>`, or fix the data on the laptop), then on the VM that hosts the module:

```bash
cd ~/aether-sc/<vm>

# EASM (previous copies: /data/mirror-backups/previous.db newest, previous-2.db)
docker compose stop aether-easm
docker run --rm --user 0:0 -v easm-mirror-data:/data --entrypoint sh tapasvi11qwe/aether-scan:latest -c \
  'cd /data && mkdir -p mirror-backups/bad && mv easm.db* mirror-backups/bad/ && cp mirror-backups/previous.db easm.db'
docker compose start aether-easm

# Aether Prism (previous-1.db newest .. previous-3.db)
docker compose stop aether-edr
docker run --rm --user 0:0 -v aether-edr-vm-data:/data --entrypoint sh tapasvi11qwe/aether-edr:latest -c \
  'cd /data && mkdir -p mirror-backups/bad && mv edr_assets.db* mirror-backups/bad/ && cp mirror-backups/previous-1.db edr_assets.db && chown 10001:10001 edr_assets.db'
docker compose start aether-edr

# VulnManagement (previous databases vuln_platform__prev_<time>, newest 2 kept)
docker compose exec vuln-db psql -U vuln -d postgres -c '\l vuln_platform*'      # find the name
docker compose stop aether-vuln
docker compose exec vuln-db psql -U vuln -d postgres \
  -c 'ALTER DATABASE vuln_platform RENAME TO vuln_platform__bad' \
  -c 'ALTER DATABASE "vuln_platform__prev_<time>" RENAME TO vuln_platform'
docker compose start aether-vuln
```

(Use the image tag from the VM's `.env` if it is not `latest`.) The next push from the laptop replaces the VM's copy
again: `python3 scripts/sc.py sync on <module>` once the laptop's data is right.

## Rotate secrets

`deploy/secrets.env` holds every shared secret. To make new ones (the topology in `deploy/topology.json` is reused):

```bash
python3 scripts/sc.py setup --rotate
python3 scripts/sc.py up laptop             # the laptop now uses the new push tokens
```

Then give every VM its new secrets. You do not need new images. Either:

- copy `deploy/out/<vm>/.env` over the `.env` in that VM's current bundle folder and run there
  `python3 sc.py up --replace-env` (hand edits in the installed `.env` are lost and modes go back to `sync`: run
  `python3 sc.py mode <module> normal` again where needed), or
- edit the changed secret keys in `~/aether-sc/<vm>/.env` by hand (values from `deploy/out/<vm>/.env`) and run
  `python3 sc.py up` in that folder.

Do this on **every** VM, the portal VM included (it holds every module's portal secret). Finally, on the laptop:
`python3 scripts/sc.py sync check`.

What a rotation changes, and what it does not:

| Secret | Effect of a new value |
|---|---|
| `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` (and one per added module) | the portal VM and the module's VM must change together, or that tile's sign-in fails with "bad ticket signature". Open module sessions stay until they end |
| `EASM_MIRROR_TOKEN`, `VULN_MIRROR_TOKEN`, `EDR_MIRROR_TOKEN` | laptop and the module's VM must change together, or pushes fail with 401 |
| `EDR_VM_ADMIN_PASSWORD`, `LAPTOP_EDR_ADMIN_PASSWORD` | take effect at once (Prism's Basic sign-in reads them from the environment) |
| `PORTAL_ADMIN_PASSWORD`, `EASM_VM_ADMIN_PASSWORD`, `LAPTOP_EASM_ADMIN_PASSWORD` | **no effect on existing users**: they only create the first admin of an empty database. Change those passwords in the portal / console, or use the portal's `--reset-admin` |
| `VM_POSTGRES_PASSWORD` (the VM's `POSTGRES_PASSWORD`) | **breaks VulnManagement's database connection** if applied as is: PostgreSQL keeps the password it was created with. Either keep the old value in the VM's `.env`, or change it in the database first: `docker exec aether-vuln-db psql -U vuln -d postgres -c "ALTER USER vuln PASSWORD '<new value>'"`, then apply the new `.env` |

Treat `deploy/secrets.env`, `deploy/laptop/.env`, `deploy/out/` and `dist/` like passwords: they are git-ignored; do
not mail or share them.

## Layout changes

Moving a module to another VM, adding a VM, or adding a module are upgrades of the topology, not of the code:
[install-multi-vm.md](install-multi-vm.md#changing-the-layout), [adding-a-module.md](adding-a-module.md).
