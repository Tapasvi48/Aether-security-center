# Sign-in and access control (RBAC)

People sign in **once**, on the Security Center portal, and see one tile for each module they may open. On the single
VM (the default) the portal is the root of the one port: `http://<vm>:8080/`, with the consoles at `/easm/`, `/vuln/`
and `/edr/` on the same address. (Three VMs, later: `http://<easm-vm>:8700`.) A portal admin decides, per user and per module, whether the module is **on or off** and **which role** the
user has there.

```
portal  /  ──(user picks a tile)──> 302 to /<module>/... with a one-time ticket ──> console session
            ──(admin takes access away)──> revoke ticket posted to the console ──> that user's sessions end at once
```

## Roles

### Portal role

| Portal role | May |
|---|---|
| `admin` | everything a user may, plus: create, edit, disable and delete users; set module access and roles; reset passwords; read the audit log |
| `user` | sign in, open the modules switched on for them, change their own password |

The last active portal admin can never be demoted, disabled or deleted. Nobody can disable or delete their own account.

### Module roles

| Module | Portal id | Roles an admin can pick | Console (single VM) | Console (three VMs) |
|---|---|---|---|---|
| Aether EASM | `easm` | `none`, `viewer`, `admin` | `http://<vm>:8080/easm/` | `http://<easm-vm>:8770` |
| Vulnerability management | `vuln` | `none`, `viewer`, `analyst`, `admin`, `oem`, `msp` | `http://<vm>:8080/vuln/` | `http://<vuln-vm>:8080` |
| EDR asset console | `edr` | `none`, `viewer`, `admin` | `http://<vm>:8080/edr/` | `http://<edr-vm>:8765` |

`none` = the module is **off** for that user: no tile, and `/api/portal/go/<module>` answers 403. Switching a module on
without picking a role gives the first role after `none` (`viewer`). `oem` and `msp` need an **organization** (the
partner whose tickets they see).

### What each role can do in each product

| Product | Role | Can |
|---|---|---|
| EASM | `viewer` | every page and every read; sign out; change own password. No scans, triage, settings, connectors, users or audit log |
| EASM | `admin` | everything: scans, triage, seeds, settings, connectors, alert tests, users, audit log, mirror settings |
| Vuln | `viewer` | read only: every page and GET; any change is refused ("Read-only account") |
| Vuln | `analyst` | the daily work: imports, triage, prioritization, tickets, reports. Not: user management, Active Directory settings |
| Vuln | `admin` | everything, including users and Active Directory / LDAP settings |
| Vuln | `oem` / `msp` | only the partner portal (`/api/portal/...`): the tickets assigned to their organization. Nothing else |
| EDR | `viewer` | every page and read, the bulk look-up and its Excel export. No change of any kind; stored keys (SOAR key, API keys) show blank |
| EDR | `admin` | everything |

**On the VMs every console is a read-only copy.** Whatever the role, changes to the data are refused there
(`403 mirror_read_only`). Roles still decide what a person may see (admin-only pages such as users, audit log and
settings) and who may manage the VM's own local accounts. On a standalone EDR VM (`EDR_ROLE=` empty) the roles apply
in full.

## First sign-in

1. Open `http://<vm>:8080/` (three VMs: `http://<easm-vm>:8700`).
2. User `admin`, password `PORTAL_ADMIN_PASSWORD` (printed by `python3 scripts/sc.py quick` / `setup` on the laptop;
   also in `deploy/secrets.env`, and on the VM in `~/aether-sc/vm-single/.env`). With an empty `PORTAL_ADMIN_PASSWORD`, the portal makes a one-time password and prints it
   once in `docker logs aether-portal`; you must change it at first sign-in.
3. The first admin is `admin` in all three modules.

An existing portal database (volume `aether-portal-data` from the earlier Aether Portal) keeps its users and passwords;
the existing users simply have the EDR module **off** until an admin switches it on.

## Create a user

Portal -> **Users** -> **Add user**:

| Field | Notes |
|---|---|
| User name | 2-64 characters: letters, digits, `.` `_` `@` `-`. EASM links an existing EASM account with the **same user name** the first time |
| Display name | shown in the consoles |
| E-mail | optional, but Vuln links accounts **by e-mail**; without one the Vuln account is `<user>@portal.local` |
| Password | leave empty to generate one (shown **once** to the admin), or type a temporary one (10+ characters, not the user name). Either way the user **must change it at first sign-in** |
| Portal role | `user` or `admin` |
| Modules | for each module: the on/off switch and the role (and organization for `oem` / `msp`) |

Give the user the portal address (`http://<vm>:8080/`) and the one-time password. At first sign-in they choose their own password; until
then they can only change it or sign out.

## Change access

| Admin action | Effect |
|---|---|
| Change a module's role | applied the next time the user opens that module from the portal (each portal sign-in re-applies the role) |
| Switch a module off (role `none`) | the tile disappears, **and** the portal posts a revoke to that console: the user's sessions there end at once and the linked account is disabled until the portal gives access back |
| Disable the user | portal sessions end; a revoke goes to every module where they had a role |
| Delete the user | the same, then the user is removed from the portal |
| Reset password | a new one-time password (shown once); the user's portal sessions end; must change at next sign-in |

The revoke is a server-to-server POST from the portal to the console's address (`PORTAL_<MOD>_INTERNAL_URL`). On the
single VM the compose file sets it to the console's container on the internal network (`http://aether-easm:8770/easm`,
`http://aether-vuln:8080/vuln`, `http://aether-edr:8765/edr`); for three VMs `sc.py setup` sets it to the same VM
address browsers use. It is best effort with a 3-second deadline and recorded in
the audit log. If a console could not be reached, the change still applies at the user's next sign-in through the
portal, and the console's own session ends at its idle / absolute limit.

A console never disables or demotes its **own last active admin** because of the portal (EASM answers 409 and logs
it).

## Sessions and sign-in limits

| | Lifetime | Idle | Settings |
|---|---|---|---|
| Portal | 8 h | 60 min | `PORTAL_SESSION_HOURS`, `PORTAL_IDLE_MINUTES` |
| EASM | 8 h | 60 min | `EASM_SESSION_HOURS`, `EASM_SESSION_IDLE_MINUTES` |
| EDR | 8 h | 60 min | `EDR_SESSION_HOURS`, `EDR_IDLE_MINUTES` |

Portal sign-in is rate limited: 5 failures per user name or 20 per address within 15 minutes
(`PORTAL_LOGIN_MAX_FAILS`, `PORTAL_LOGIN_MAX_FAILS_PER_IP`, `PORTAL_LOGIN_WINDOW_SECONDS`). Every write and every
sign-in is in the portal's audit log (**Audit** page; kept `PORTAL_AUDIT_KEEP_DAYS`, 365).

## Tickets and secrets

- Signed ticket ("pt1", HMAC-SHA256), valid **60 seconds**, **single use**, for one module (audience `easm`, `vuln` or
  `edr`). Clocks may differ by at most 30 seconds.
- **One secret per module**: `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET` on the portal. Each
  console's `PORTAL_SECRET` equals its own module's secret. A secret shorter than 32 characters switches that module
  off ("not set up" on the tile).
- `sc.py setup` makes all three and writes them into the right `.env` files. Never reuse one secret for two modules.
- `PORTAL_URL` on each console = the portal's browser address: `/` on the single VM (same origin), or
  `http://<easm-vm>:8700` for three VMs. `PORTAL_ONLY=1` makes the console's sign-in page send people to the portal.
  A signed-out browser goes to `/?app=<module>` and lands in that module after sign-in.
- Single VM: the portal runs with `PORTAL_GATEWAY=1` (tiles and `/api/portal/go/<module>` use `/easm`, `/vuln`, `/edr`
  on its own address; `PORTAL_<MOD>_URL` stays empty) and `PORTAL_TRUST_PROXY=1` (the Origin check and the cookie
  Secure flag follow the gateway's `X-Forwarded-Host` / `X-Forwarded-Proto`).

## Break-glass (when the portal is down or you are locked out)

Single VM (the default; everything in `~/aether-sc/vm-single/.env`):

| What | How |
|---|---|
| EASM | `http://<vm>:8080/easm/?local=1`, user `admin`, password `EASM_ADMIN_PASSWORD` (for a new volume; an existing `easm-mirror-data` volume keeps the earlier admin password) |
| EDR | `http://<vm>:8080/edr/?local=1`, Basic sign-in with `EDR_ADMIN_USER` / `EDR_ADMIN_PASSWORD` (always admin) |
| Vulnerability management | `http://<vm>:8080/vuln/?local=1` shows the password form for a **local** Vuln account (see below) |
| Portal itself | `docker exec aether-portal python -m portal --reset-admin admin` prints a new one-time password for `admin` (creates the user if missing, enables it, makes it a portal admin, ends its sessions) |

A local Vuln account: create one in advance on the Vuln **Users** page while signed in as an admin through the portal
(users and roles stay writable on the read-only copy). On a VM with no Vuln account at all, the first one can only be
made from inside the container (nobody who merely reaches the port can claim it):

```bash
docker exec -it aether-vuln python -c "import json,urllib.request as u; print(u.build_opener(u.ProxyHandler({})).open(u.Request('http://127.0.0.1:8080/api/auth/setup', data=json.dumps({'name':'Break-glass admin','email':'admin@vm.local','password':'CHOOSE-A-LONG-PASSWORD'}).encode(), headers={'Content-Type':'application/json'})).read().decode())"
```

Three VMs:

| Where | How |
|---|---|
| EASM VM console | `http://<easm-vm>:8770/?local=1`, user `admin`, password `EASM_ADMIN_PASSWORD` from the EASM VM's `.env` (for a new volume; an existing volume keeps the earlier admin password) |
| EDR VM console | `http://<edr-vm>:8765/?local=1`, Basic sign-in with `EDR_ADMIN_USER` / `EDR_ADMIN_PASSWORD` from the EDR VM's `.env` (always admin) |
| Vuln VM console | `http://<vuln-vm>:8080/?local=1`, a local Vuln account as above (container `vulnmanagement-offline-backend-1`; [install-vm.md](install-vm.md)) |
| Portal itself | on the EASM VM: `docker exec aether-portal python -m portal --reset-admin admin` |

Keep the VM `.env` files (or `deploy/secrets.env` on the laptop) somewhere safe: they hold the break-glass passwords.

## The laptop

The laptop consoles do **not** use the portal by default: they keep local sign-in (EASM `admin` /
`EASM_ADMIN_PASSWORD`, EDR Basic `admin` / `EDR_ADMIN_PASSWORD`, a Vuln admin you create in the browser on first
visit). To try the portal on the laptop too:

1. Copy `PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET` and `PORTAL_EDR_SECRET` from `deploy/secrets.env` into
   `deploy/laptop/.env`, and set `PORTAL_URL=http://127.0.0.1:8700`.
2. Create the first Vuln admin on the laptop **before** this step (with portal sign-in on, the first admin can only be
   made from inside the container).
3. `docker compose -f deploy/laptop/docker-compose.yml --env-file deploy/laptop/.env --profile portal up -d`
   (the portal runs from the EASM image on port 8700).

## Hosting the portal on another VM (advanced, manual)

This applies to the **three-VM** layout only. On the single VM the portal and every console are on the same machine.

The portal ships in all three images, but `sc.py setup` and the compose files run it on the **EASM VM** only
(`--portal-on` accepts `easm`). To move it to the Vuln VM, which has a ready `portal` service in its compose file:

1. **Users.** On the EASM VM, copy the portal's database out:
   ```bash
   docker stop aether-portal
   docker cp aether-portal:/data/portal/portal.db ./portal.db
   ```
   Copy `portal.db` to the Vuln VM as `~/aether-sc/vm-vuln/data/portal/portal.db` (skip this to start with a new
   portal and a new first admin).
2. **Settings.** On the Vuln VM, next to `~/aether-sc/vm-vuln/docker-compose.yml`, create `portal.env` (plain
   `KEY=value` lines, values from the laptop's `deploy/secrets.env` and your VM addresses):
   ```
   PORTAL_ADMIN_USER=admin
   PORTAL_ADMIN_PASSWORD=<PORTAL_ADMIN_PASSWORD>
   PORTAL_EASM_SECRET=<PORTAL_EASM_SECRET>
   PORTAL_VULN_SECRET=<PORTAL_VULN_SECRET>
   PORTAL_EDR_SECRET=<PORTAL_EDR_SECRET>
   PORTAL_EASM_URL=http://<easm-vm>:8770
   PORTAL_VULN_URL=http://<vuln-vm>:8080
   PORTAL_EDR_URL=http://<edr-vm>:8765
   PORTAL_EASM_INTERNAL_URL=http://<easm-vm>:8770
   PORTAL_VULN_INTERNAL_URL=http://<vuln-vm>:8080
   PORTAL_EDR_INTERNAL_URL=http://<edr-vm>:8765
   ```
   `chmod 600 portal.env`.
3. **Start it.** Add `COMPOSE_PROFILES=portal` to `~/aether-sc/vm-vuln/.env` (so every later `up` starts it too), then
   `cd ~/aether-sc/vm-vuln && docker compose up -d` (or explicitly `docker compose --profile portal up -d`). Open port
   8700 on the Vuln VM's firewall.
4. **Point the consoles at it.** In the `.env` of all three VMs set `PORTAL_URL=http://<vuln-vm>:8700`, then
   `docker compose up -d` in each `~/aether-sc/vm-<name>/`.
5. **Retire the old one.** On the EASM VM remove `PORTAL_VULN_SECRET` and `PORTAL_EDR_SECRET` from its `.env` and keep
   the portal container stopped: start only the console with
   `cd ~/aether-sc/vm-easm && docker compose up -d aether-easm` (`sc.py up` there starts the portal again).

Later `sc.py setup` / `bundle` runs still write `PORTAL_URL=http://<easm-vm>:8700`; `sc.py up` on a VM keeps the
existing `.env` and only lists the difference, so do not use `--replace-env` on a VM after this change.
