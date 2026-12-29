# Aether Portal: one sign-in for EASM and VulnManagement

> **Security Center (Dec 2026):** this repository now holds EASM, vulnerability management and the EDR asset console.
> Deploy all three with `scripts/sc.py` and the compose files in `deploy/` (see [docs/README.md](../../docs/README.md)).
> `docker-compose.vm.yml` and the EDR-automate clone URL mentioned below are replaced by `deploy/vm-easm/`; the portal
> now covers three modules and runs as `python -m portal` ([docs/rbac.md](../../docs/rbac.md)). The EASM details below still apply.

Aether Portal is one sign-in page on the VM for both consoles:

| Port | What |
|---|---|
| 8700 | Aether Portal: sign in, pick a console, manage users and roles |
| 8770 | Aether EASM (the read-only mirror the laptop pushes to) |
| 8080 | VulnManagement (offline mode) |

People sign in once at `http://<vm>:8700`, see a tile per console with their role there, and click one. The portal
sends them on with a one-use signed ticket that lives 60 seconds; the console checks it, creates or updates their
account with the role the portal gives, and opens a normal session. Each console keeps its own password sign-in as a
break-glass way in.

## Roles

* **Portal role**: `admin` creates and edits user profiles, resets passwords, sets roles, reads the audit log; `user`
  only signs in, opens consoles and changes their own password.
* **Per console** (set for each user separately):
  * EASM: no access, `viewer`, `admin`
  * VulnManagement: no access, `viewer`, `analyst`, `admin`, `oem`, `msp` (`oem` / `msp` need the organization whose
    tickets they may see)
* The portal re-applies the role at every sign-in through it. Setting a console to "no access", disabling or deleting a
  user in the portal also tells that console straight away (server to server) to disable the linked account; a
  console never disables or demotes its own last active admin.
* The last active portal admin can't be demoted, disabled or deleted.

## Start it on the VM (one VM, three services)

The portal runs from the same `tapasvi11qwe/aether-scan` image as the EASM mirror, as a second service in
`docker-compose.vm.yml`, so there is no extra image to carry to the VM.

1. Make two secrets (any machine): `python3 -c "import secrets; print(secrets.token_hex(32))"`, twice.
2. EASM folder on the VM, `.env` (from `vm.env.example`): `PORTAL_EASM_SECRET=<first>`, `PORTAL_VULN_SECRET=<second>`,
   optionally `PORTAL_ADMIN_PASSWORD=` and `PORTAL_ONLY=1`. Then `docker compose -f docker-compose.vm.yml up -d`.
3. VulnManagement folder on the VM, its `.env`: `PORTAL_SECRET=<second>` (optionally `PORTAL_ONLY=1`), then
   `docker compose up -d`.
4. `docker logs aether-portal` shows the first admin password once (if `PORTAL_ADMIN_PASSWORD` was empty); sign in at
   `http://<vm>:8700` as `admin` and set a new password. The first admin gets admin on both consoles.
5. Users page: **Add user** (user name, name, e-mail, a temporary password they must change, portal role, a role per
   console). E-mail is what VulnManagement links accounts by; without one it uses `<user>@portal.local`.

Linking existing accounts: the first portal sign-in links an EASM account with the same user name and a
VulnManagement account with the same e-mail, so the portal's `admin` becomes EASM's existing `admin`.

Portal settings (`aether-portal` service): `PORTAL_PORT` (8700), `PORTAL_DB_PATH`, `PORTAL_ADMIN_USER` (admin),
`PORTAL_ADMIN_PASSWORD`, `PORTAL_SESSION_HOURS` (8), `PORTAL_IDLE_MINUTES` (60), `PORTAL_COOKIE_SECURE` (auto),
`PORTAL_TRUST_PROXY` (0), `PORTAL_EASM_SECRET`, `PORTAL_EASM_URL`, `PORTAL_EASM_INTERNAL_URL`, `PORTAL_VULN_SECRET`,
`PORTAL_VULN_URL`, `PORTAL_VULN_INTERNAL_URL`. Empty `*_URL` = the address the browser used for the portal, with port
8770 / 8080. Locked out: `docker exec aether-portal python -m portal --reset-admin admin` prints a new password.

## EASM console settings

| Variable | Default | Meaning |
|---|---|---|
| `PORTAL_SECRET` | empty (off) | The secret shared with the portal: the same value as the portal's `PORTAL_EASM_SECRET`. At least 32 characters; shorter or empty switches portal sign-in off and every ticket is refused. Use a different secret for VulnManagement. Generate one with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`. |
| `PORTAL_URL` | empty | The portal's address as the browser sees it, e.g. `https://vm.example:8700/`. Empty = the same host the browser used for this console, port 8700, same scheme. Behind the one-port gateway use `/` (the portal sits at the root of the same origin): the sign-in page then links to `/?app=easm`, and with `PORTAL_ONLY=1` goes there by itself. |
| `PORTAL_ONLY` | `0` | `1`: the sign-in page only offers "Sign in with Aether Portal". The local password form stays reachable at `/?local=1` (break-glass for admins). Has no effect while `PORTAL_SECRET` is off. |

Example (docker compose, `environment:` of the EASM console):

```yaml
PORTAL_SECRET: ${PORTAL_EASM_SECRET}
PORTAL_URL: ""          # same host, port 8700
PORTAL_ONLY: "1"
```

The console and the portal must agree on the time to within 30 seconds (tickets live 60 seconds).

## What happens on the EASM side

* `GET /api/easm/auth/portal?ticket=...` checks the ticket (signature, issuer `aether-portal`, audience `easm`,
  times, one use only), finds or creates the account, applies the role the portal gives (`viewer` or `admin`), starts a
  normal EASM session and redirects to `/`. A refused ticket shows a short page with the reason and a link back to the
  portal. Every outcome is in the audit log with via `portal`.
* Accounts are matched by the portal's user id. The first time, an existing account with the same user name is linked
  (a local account keeps its password as a break-glass way in); otherwise a new account is created with no local
  password (shown as "Portal" on the Users page).
* The role is set again at every portal sign-in, so the Users page shows portal-managed roles as "Managed in Aether
  Portal": change them in the portal.
* A session opened through the portal is not held to a pending "change your temporary password"; that still applies to
  password sign-ins.
* `POST /api/easm/auth/portal/revoke` with `{"ticket": ...}` (sent by the portal, server to server, when someone loses
  access or is disabled there) disables the linked account and ends its sessions. The next portal sign-in for that
  person, once the portal gives access back, enables it again. An account an EASM admin disabled here stays disabled.
* The last active EASM admin is never disabled or demoted by the portal; the attempt is written to the audit log
  (revoke answers 409).
* `GET /api/easm/auth/portal/config` (no sign-in needed) tells the sign-in page whether the portal is on, its address
  and whether it is the only way in. Signed-in users also find an "Aether Portal" link in the user menu.

## On the VM mirror (`EASM_ROLE=mirror`)

Portal sign-in and revoke work the same on the read-only mirror. Accounts, portal links and used ticket ids belong to
the VM and survive every laptop push (unless `EASM_MIRROR_USERS=laptop` makes the VM take the laptop's accounts).
