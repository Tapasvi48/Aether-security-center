# Hello module: an example Security Center module

The smallest working module for Aether Security Center. It does nothing useful on purpose: it shows the
signed-in user's name and role. Use it to see what a new module needs, or as a starting point for one.
It uses the Python 3 standard library only.

## The contract in plain words

A module is any web app that keeps five promises.

1. **It lives under one base path.** Here it is `/hello` (env `HELLO_BASE_PATH`). Every VM's gateway sends
   `/hello/...` to the module unchanged. The module also answers without the prefix, and `/` redirects to `/hello/`.
2. **It has a health check.** `GET /hello/api/health` returns `{"ok": true}`.
3. **It accepts the portal's sign-in ticket.** After someone signs in at the portal and clicks the module's tile,
   the portal sends the browser to `<module URL><sso.redeem>?ticket=<pt1 ticket>`. Here that is
   `/hello/api/auth/portal?ticket=...`. The module:
   - checks the ticket with its own copy of `portal/ticket.py` (here `hello_ticket.py`): the HMAC signature with
     `PORTAL_SECRET`, type `login`, audience `hello` (the module id), not expired, and never used before
     (single-use `jti`);
   - checks that the role in the ticket is one of its roles (`viewer` or `admin`);
   - starts its own session (a random token in an HttpOnly, SameSite=Lax cookie, kept in a server-side table) and
     redirects to its home page.

   It never asks for a password: the portal is the only sign-in.
4. **It accepts the portal's sign-out push.** When an admin removes someone's access, or disables or deletes the
   user, the portal server sends `POST <internal URL><sso.revoke>` with JSON `{"ticket": "<pt1 revoke ticket>"}`.
   Here that is `/hello/api/auth/portal/revoke`. The module checks the ticket the same way (type `revoke`) and
   ends every session of that user. The ticket is the only authentication on this call.
5. **It sends signed-out people back to the portal.** The sign-in link is `PORTAL_URL` + `/?app=hello`. The portal
   then sends the browser straight back into this module after sign-in.

Roles, names, icon and colours come from the module's registry entry, `module/module.json`. The portal draws the
tile, the user editor and the role list from it, so the portal needs no code change for a new module. Existing
users start with the new module switched off. A portal admin switches it on per user and picks the role.

## Files

| File | What it is |
|---|---|
| `hello.py` | the module (one file, `http.server`) |
| `hello_ticket.py` | an unchanged copy of `portal/ticket.py`, the pt1 ticket checker |
| `Dockerfile` | `python:3.12-slim`, runs as a non-root user, port 8790, has a HEALTHCHECK |
| `module/module.json` | the registry entry (id `hello`, env prefix `HELLO`, roles viewer/admin, no laptop sync) |
| `module/vm.yml` | the compose fragment for a VM (service `aether-hello` on the `apps` network) |
| `module/normal.yml` | normal-mode override (no change: this module has no read-only sync mode) |
| `module/laptop.yml` | the compose fragment for the laptop (port `HELLO_HOST_PORT`, default 8790) |
| `test_hello.py` | end-to-end test: mint a ticket, sign in, see the user, revoke, session gone |

## Settings (environment)

| Variable | Default | Meaning |
|---|---|---|
| `HELLO_PORT` | 8790 | port to listen on |
| `HELLO_BASE_PATH` | `/hello` | base path (`""` = none) |
| `PORTAL_SECRET` | (empty) | the portal's `PORTAL_HELLO_SECRET`, at least 32 characters; empty = sign-in off |
| `PORTAL_URL` | `/` | the portal's browser address (`/` behind the same gateway, or `http://10.0.0.11:8080`) |
| `HELLO_TRUST_PROXY` | 0 | 1 = trust the gateway's `X-Forwarded-Proto` for the cookie's Secure flag |
| `HELLO_COOKIE_SECURE` | auto | 1 / 0 to force the Secure flag |
| `HELLO_SESSION_HOURS` | 8 | session lifetime |

On the portal side the module needs `PORTAL_HELLO_SECRET` (the same value), and its addresses come from the
modules file that `sc.py` writes, or from `PORTAL_HELLO_URL` / `PORTAL_HELLO_INTERNAL_URL`, which win.

## Try it

Run it alone:

```
PORTAL_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))") python3 examples/hello-module/hello.py
```

Run the test from the repository root:

```
python -m pytest examples/hello-module/test_hello.py -q
```

Add it to an install: copy `examples/hello-module/module/` to `deploy/modules/hello/`, build the image
(`docker build -t aether-hello:1 examples/hello-module`), and place `hello` on a VM with `sc.py`. To check what the
portal will offer, run `python -m portal --list-modules` with `SC_MODULES_FILE` pointing at the modules file.
