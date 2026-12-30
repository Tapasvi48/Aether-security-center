# Sign-in and access control (RBAC)

People sign in **once**, on the Security Center portal, and see one tile for each module they may open, wherever the
module runs. The portal is at `/` of the **portal VM**: `http://<vm>:8080/` on a single VM, or the VM marked `portal`
in a several-VM layout (`python3 scripts/sc.py modules` on the laptop prints it). A portal admin decides, per user and
per module, whether the module is **on or off** and **which role** the user has there. This one RBAC covers every
module in the registry, including modules added later.

```
portal  /  ──(user picks a tile)──> 302 to the module (same VM or another VM) with a one-time ticket ──> module session
            ──(admin takes access away)──> revoke ticket posted to the module ──> that user's sessions end at once
```

## Roles

### Portal role

| Portal role | May |
|---|---|
| `admin` | everything a user may, plus: create, edit, disable and delete users; set module access and roles; reset passwords; read the audit log |
| `user` | sign in, open the modules switched on for them, change their own password |

The last active portal admin can never be demoted, disabled or deleted. Nobody can disable or delete their own account.

### Module roles

The roles come from each module's `module.json` (`deploy/modules/<id>/`); the portal shows them without any change of
its own. The built-in modules:

| Module | Portal id | Roles an admin can pick | Address |
|---|---|---|---|
| Aether EASM | `easm` | `none`, `viewer`, `admin` | `/easm/` on the VM that hosts EASM |
| VulnManagement | `vuln` | `none`, `viewer`, `analyst`, `admin`, `oem`, `msp` | `/vuln/` on its VM |
| Aether Prism (EDR asset console) | `edr` | `none`, `viewer`, `admin` | `/edr/` on its VM |
| a module you add | its `id` | `none` + the `roles` in its `module.json` | `/<base_path>/` on its VM |

`none` = the module is **off** for that user: no tile, and `/api/portal/go/<module>` answers 403. Switching a module on
without picking a role gives the first role in its list (`viewer` for the built-ins). Roles listed in a module's
`org_roles` (`oem` and `msp` in VulnManagement) need an **organization** (the partner whose tickets they see).

### What each role can do in each product

| Product | Role | Can |
|---|---|---|
| EASM | `viewer` | every page and every read; sign out; change own password. No scans, triage, settings, connectors, users or audit log |
| EASM | `admin` | everything: scans, triage, seeds, settings, connectors, alert tests, users, audit log, mirror settings |
| Vuln | `viewer` | read only: every page and GET; any change is refused ("Read-only account") |
| Vuln | `analyst` | the daily work: imports, triage, prioritization, tickets, reports. Not: user management, Active Directory settings |
| Vuln | `admin` | everything, including users and Active Directory / LDAP settings |
| Vuln | `oem` / `msp` | only the partner portal (`/api/portal/...`): the tickets assigned to their organization. Nothing else |
| Prism | `viewer` | every page and read, the bulk look-up and its Excel export. No change of any kind; stored keys (SOAR key, API keys) show blank |
| Prism | `admin` | everything |

A module you add maps the ticket's role to its own permissions ([adding-a-module.md](adding-a-module.md)).

**A module in `sync` mode is a read-only copy.** Whatever the role, changes to the data are refused there
(`403 mirror_read_only`). Roles still decide what a person may see (admin-only pages such as users, audit log and
settings) and who may manage the VM's own local accounts. A module in `normal` mode (`sc.py mode <module> normal` on
its VM) applies the roles in full.

## First sign-in

1. Open the portal VM: `http://<portal-vm>:<port>/`.
2. User `admin`, password `PORTAL_ADMIN_PASSWORD` (printed by `python3 scripts/sc.py quick` / `setup` on the laptop;
   also in `deploy/secrets.env`, and in the portal VM's `~/aether-sc/<vm>/.env`). With an empty
   `PORTAL_ADMIN_PASSWORD`, the portal makes a one-time password and prints it once in `docker logs aether-portal`;
   you must change it at first sign-in.
3. A brand-new portal makes that first admin an `admin` in every module it knows at that moment.

An existing portal database (volume `aether-portal-data` on the portal VM) keeps its users and passwords. A module
that is new to the portal is **off** for every existing user, the admins included, until an admin switches it on
(also for their own account). Access rows of a module that is no longer registered are kept but ignored, so putting
the module back restores them.

## Create a user

Portal -> **Users** -> **Add user**:

| Field | Notes |
|---|---|
| User name | 2-64 characters: letters, digits, `.` `_` `@` `-`. EASM links an existing EASM account with the **same user name** the first time |
| Display name | shown in the modules |
| E-mail | optional, but Vuln links accounts **by e-mail**; without one the Vuln account is `<user>@portal.local` |
| Password | leave empty to generate one (shown **once** to the admin), or type a temporary one (10+ characters, not the user name). Either way the user **must change it at first sign-in** |
| Portal role | `user` or `admin` |
| Modules | for each module: the on/off switch and the role (and organization for `oem` / `msp`) |

Give the user the portal address and the one-time password. At first sign-in they choose their own password; until
then they can only change it or sign out.

## Change access

| Admin action | Effect |
|---|---|
| Change a module's role | applied the next time the user opens that module from the portal (each portal sign-in re-applies the role) |
| Switch a module off (role `none`) | the tile disappears, **and** the portal posts a revoke to that module: the user's sessions there end at once and the linked account is disabled until the portal gives access back |
| Disable the user | portal sessions end; a revoke goes to every module where they had a role |
| Delete the user | the same, then the user is removed from the portal |
| Reset password | a new one-time password (shown once); the user's portal sessions end; must change at next sign-in |

The revoke is a server-to-server POST from the portal to the module's address as the portal server reaches it, plus
the module's revoke path:

| Module on | The portal posts to |
|---|---|
| the portal VM | the module's container on the internal network, e.g. `http://aether-edr:8765/edr/api/auth/portal/revoke` |
| another VM | that VM's gateway, e.g. `http://10.0.0.12:8080/edr/api/auth/portal/revoke` |

`sc.py` writes these addresses into the portal's `modules.json`; `PORTAL_<MODULE>_INTERNAL_URL` in the portal's
environment overrides one. The push is best effort with a 3-second deadline and recorded in the audit log
(`revoke push <module>`). It fails when the portal VM cannot reach the other VM's port, or when that VM uses HTTPS with
Caddy's own CA ([install-multi-vm.md](install-multi-vm.md#https-between-vms)). Then the change still applies at the
user's next sign-in through the portal, and the module's own session ends at its idle / absolute limit.

A module never disables or demotes its **own last active admin** because of the portal (EASM answers 409 and logs
it).

## Sessions and sign-in limits

| | Lifetime | Idle | Settings |
|---|---|---|---|
| Portal | 8 h | 60 min | `PORTAL_SESSION_HOURS`, `PORTAL_IDLE_MINUTES` |
| EASM | 8 h | 60 min | `EASM_SESSION_HOURS`, `EASM_SESSION_IDLE_MINUTES` |
| Prism | 8 h | 60 min | `EDR_SESSION_HOURS`, `EDR_IDLE_MINUTES` |

Portal sign-in is rate limited: 5 failures per user name or 20 per address within 15 minutes
(`PORTAL_LOGIN_MAX_FAILS`, `PORTAL_LOGIN_MAX_FAILS_PER_IP`, `PORTAL_LOGIN_WINDOW_SECONDS`). Every write and every
sign-in is in the portal's audit log (**Audit** page; kept `PORTAL_AUDIT_KEEP_DAYS`, 365).

## Tickets and secrets

- Signed ticket ("pt1", HMAC-SHA256, `portal/ticket.py`), valid **60 seconds**, **single use**, for one module
  (audience = the module id: `easm`, `vuln`, `edr`, ...). Clocks may differ by at most 30 seconds: with several VMs,
  keep all VM clocks within 30 seconds of each other.
- **One secret per module**: `PORTAL_<PREFIX>_SECRET` (`PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`,
  `PORTAL_EDR_SECRET`, and for a module you add, its `env_prefix`). The portal VM's `.env` holds every placed module's
  secret; the module's VM holds its own, which the container reads as `PORTAL_SECRET`. A secret shorter than 32
  characters switches that module off ("not set up" on the tile).
- `sc.py setup` makes them all, once, in `deploy/secrets.env`, and writes them into the right `.env` files. Never reuse
  one secret for two modules.
- `PORTAL_URL` on each module = the portal's browser address: `/` on the portal VM (same origin), the portal VM's
  address (`http://10.0.0.11:8080`) on every other VM. `PORTAL_ONLY=1` makes the module's sign-in page send people to
  the portal. A signed-out browser goes to `<PORTAL_URL>/?app=<module>` and lands in that module after sign-in.
- The portal runs with `PORTAL_GATEWAY=1` and `PORTAL_TRUST_PROXY=1` (the Origin check and the cookie Secure flag follow
  the gateway's `X-Forwarded-Host` / `X-Forwarded-Proto`). Its module list is `SC_MODULES_FILE`
  (`/etc/aether/modules.json`, the bundle's `modules.json`); check it with
  `docker exec aether-portal python -m portal --list-modules`.

## Break-glass (when the portal is down or you are locked out)

The quickest way, on the laptop or on the VM that runs the console:

```bash
python3 scripts/sc.py reset-login easm [user]      # laptop (in the repository folder)
python3 sc.py reset-login easm [user]              # VM (in ~/aether-sc/<vm>/)
python3 sc.py reset-login vuln [email]             # vulnerability management signs in with an email
python3 sc.py reset-login edr                      # Prism: a new EDR_ADMIN_PASSWORD, container restarted
python3 sc.py reset-login portal [user]            # the sign-in portal (on the portal VM)
```

It prints a one-time password. The user is switched on again and earlier failed attempts no longer count; EASM and
vulnerability management ask for a new password at the next sign-in. Without a user, the console's admin is reset
(EASM `admin`; Vuln the oldest admin, or a new `admin@local` when there is none). `python3 sc.py status` shows each
console's address and how you sign in to it.

The manual ways, for reference:

Each module's break-glass sign-in is on the VM that hosts it, with the values from that VM's `~/aether-sc/<vm>/.env`:

| What | How |
|---|---|
| EASM | `http://<vm>:<port>/easm/?local=1`, user `admin`, password `EASM_ADMIN_PASSWORD` (for a new volume; an existing `easm-mirror-data` volume keeps the earlier admin password) |
| Prism | `http://<vm>:<port>/edr/?local=1`, Basic sign-in with `EDR_ADMIN_USER` / `EDR_ADMIN_PASSWORD` (always admin) |
| VulnManagement | `http://<vm>:<port>/vuln/?local=1` shows the password form for a **local** Vuln account (see below) |
| Portal itself | on the portal VM: `docker exec aether-portal python -m portal --reset-admin admin` prints a new one-time password for `admin` (creates the user if missing, enables it, makes it a portal admin, ends its sessions) |

A local Vuln account: create one in advance on the Vuln **Users** page while signed in as an admin through the portal
(users and roles stay writable on the read-only copy). On a VM with no Vuln account at all, the first one can only be
made from inside the container (nobody who merely reaches the port can claim it):

```bash
docker exec -it aether-vuln python -c "import json,urllib.request as u; print(u.build_opener(u.ProxyHandler({})).open(u.Request('http://127.0.0.1:8080/api/auth/setup', data=json.dumps({'name':'Break-glass admin','email':'admin@vm.local','password':'CHOOSE-A-LONG-PASSWORD'}).encode(), headers={'Content-Type':'application/json'})).read().decode())"
```

Keep the VM `.env` files (or `deploy/secrets.env` on the laptop) somewhere safe: they hold the break-glass passwords.

## Which VM hosts the portal

The topology decides: the VM whose `--vm` list holds `portal`, else the first VM
(`--vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr`). The portal runs from the EASM image, so the portal
VM's bundle carries that image even when EASM runs elsewhere.

The portal's users live in the volume `aether-portal-data` **on the portal VM**. Putting the portal on another VM
starts an empty portal there (a new first `admin`), unless you copy that volume across by hand:
[install-multi-vm.md](install-multi-vm.md#copying-a-modules-volumes-by-hand) (container `aether-portal`, volume
`aether-portal-data`). Tell people the new sign-in address.

## The laptop

The laptop consoles do **not** use the portal by default: they keep local sign-in (EASM `admin` /
`EASM_ADMIN_PASSWORD`, Prism Basic `admin` / `EDR_ADMIN_PASSWORD`, a Vuln admin you create in the browser on first
visit). To try the portal on the laptop too:

1. Create the first Vuln admin on the laptop **before** this (with portal sign-in on, the first admin can only be
   made from inside the container).
2. Copy the `PORTAL_<MODULE>_SECRET` lines (`PORTAL_EASM_SECRET`, `PORTAL_VULN_SECRET`, `PORTAL_EDR_SECRET`, ...) from
   `deploy/secrets.env` into `deploy/laptop/.env`, and add `PORTAL_URL=http://127.0.0.1:8700`. Then
   `python3 scripts/sc.py up laptop` (the consoles pick up the secrets; `setup` keeps these hand-added lines).
3. Start the portal (port 8700, from the EASM image, module list `deploy/laptop/modules.json`):

   ```bash
   docker compose -f deploy/base/laptop-base.yml -f deploy/modules/easm/laptop.yml -f deploy/modules/vuln/laptop.yml \
     -f deploy/modules/edr/laptop.yml -f deploy/laptop/generated.yml --env-file deploy/laptop/.env \
     --project-directory deploy/laptop --profile portal up -d aether-portal
   ```

   (Add `-f deploy/modules/<module>/laptop.yml` for any module you added.)
