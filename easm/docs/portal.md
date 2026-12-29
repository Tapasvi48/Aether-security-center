# Aether Portal sign-in

Aether Portal is one sign-in page for the consoles on the VM: this EASM console (port 8770) and VulnManagement
(port 8080). People sign in once at the portal (port 8700), pick a console, and the portal sends them there with a
short-lived signed ticket. The portal's admin decides who may open which console and with which role.

The portal's own setup is described in its own section (added separately). This page covers the EASM side.

## EASM console settings

| Variable | Default | Meaning |
|---|---|---|
| `PORTAL_SECRET` | empty (off) | The secret shared with the portal: the same value as the portal's `PORTAL_EASM_SECRET`. At least 32 characters; shorter or empty switches portal sign-in off and every ticket is refused. Use a different secret for VulnManagement. Generate one with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`. |
| `PORTAL_URL` | empty | The portal's address as the browser sees it, e.g. `https://vm.example:8700/`. Empty = the same host the browser used for this console, port 8700, same scheme. |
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
