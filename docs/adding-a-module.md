# Adding a module

A module is any web app that sits behind the Security Center sign-in portal, runs on one VM behind that VM's gateway,
and (optionally) gets its data pushed from the laptop. Adding one needs **no change to the portal or to `sc.py`**: you
add one folder, `deploy/modules/<id>/`, and build the module's image. The portal then shows a tile for it, its roles
appear in the user editor, and one sign-in covers it like every other module.

A complete working example ships in [`examples/hello-module/`](../examples/hello-module/): a small Python
(standard library only) app that shows who you are and your role. Its `README.md` explains the code. This page is the
contract and the steps.

## 1. The contract a module must meet

| # | Promise | Details |
|---|---|---|
| 1 | **Serve under one base path** | Everything under `/<id>/` (or the `base_path` in `module.json`). The gateway passes `/<base>` and `/<base>/*` to the module **unchanged**, so the module sees the prefix. Read it from an env variable (convention `<PREFIX>_BASE_PATH`, for example `HELLO_BASE_PATH=/hello`). Answering also without the prefix (direct access, the laptop) is a good idea. |
| 2 | **Listen inside the VM only** | One port inside the container (`internal_port`), on the Docker network `apps`. No published port on a VM: only the gateway publishes. |
| 3 | **A health endpoint** | `GET <base><health>` answers `200` when the module works (`sc.py up` and `sc.py status` call it through the gateway, for example `/hello/api/health`). |
| 4 | **Redeem the portal's sign-in ticket** | `GET <base><sso.redeem>?ticket=<pt1 ticket>`. Check it with the module's `PORTAL_SECRET` (below), type `login`, audience = the module id, not expired, never used before. Check that the ticket's `role` is one of the module's roles. Start the module's own session (its own cookie name) and redirect into the app. |
| 5 | **Accept the portal's sign-out push** | `POST <base><sso.revoke>` with JSON `{"ticket": "<pt1 ticket>"}`, type `revoke`. Check it the same way, end every session of that user (`sub`), answer `2xx`. The ticket is the only authentication of this call. |
| 6 | **Send signed-out people to the portal** | The sign-in link is `PORTAL_URL` + `/?app=<id>`. The portal sends the browser back into the module after sign-in. Do not ask for a password yourself (a local break-glass sign-in is fine). |
| 7 | **Read two env variables** | `PORTAL_SECRET`: the portal's `PORTAL_<PREFIX>_SECRET` for this module (32+ characters; shorter or empty = sign-in off). `PORTAL_URL`: the portal's browser address: `/` when the portal is on the same VM, else e.g. `http://10.0.0.11:8080` (`sc.py` writes the right one into each VM's `.env`). |
| 8 | **Optional: laptop -> VM sync** | Only if the module has a laptop side worth copying. See [Optional: sync](#optional-laptop---vm-sync). |

### The ticket ("pt1")

Use the reference checker [`portal/ticket.py`](../portal/ticket.py) (standard library only): import it, or copy the
file unchanged into the module (the hello module's `hello_ticket.py` is such a copy) and call:

```python
payload = ticket.verify(token, secret, aud="hello", typ="login", replay=ticket.ReplayGuard())
```

`verify` raises `TicketError` with a short reason that is safe to show the user ("ticket expired", "ticket already
used", ...). The format, for a module written in another language:

```
token   = "pt1." + B + "." + b64url_nopad(HMAC_SHA256(secret_bytes, ("pt1." + B).encode()))
B       = b64url_nopad(json.dumps(payload, separators=(",", ":")).encode())
payload = {typ: "login"|"revoke", iss: "aether-portal", aud: <module id>, jti: 32 hex, iat: int, exp: iat + 60,
           sub: <portal user id as string>, username, email (or null), name, role (null for revoke), org (or null)}
```

Accept a ticket only when: the signature matches (constant-time compare), `iss` is `aether-portal`, `aud` is your id,
`iat` is at most 30 s in the future, `exp` has not passed (30 s leeway), `exp - iat` is at most 60, and the `jti` was
not seen before (remember used `jti` values until `exp` + 300 s).

`role` is one of the role ids in your `module.json`; `org` is set for roles listed in `org_roles`. Map them to your
module's own permissions.

## 2. The four files in `deploy/modules/<id>/`

| File | Required | What |
|---|---|---|
| `module.json` | yes | the registry entry (below) |
| `vm.yml` | yes | compose fragment for a VM: the module's service(s). Default mode: read-only copy if the module has sync, else a normal module |
| `normal.yml` | no | compose override added on a VM when the module's mode is `normal`. Keep it even if it changes nothing (the hello module only adds a label) |
| `laptop.yml` | yes | compose fragment for the laptop: the full console with a port on `127.0.0.1` |

### `module.json`, annotated

The hello module's entry, with every field explained below:

```json
{
  "id": "hello",
  "name": "Hello module",
  "short": "Hello",
  "blurb": "Example module: shows who you are and your role. Proves the plug-in contract.",
  "icon": "grid",
  "color": ["#8b5cf6", "#5b21b6"],
  "order": 90,
  "base_path": "/hello",
  "service": "aether-hello",
  "internal_port": 8790,
  "health": "/api/health",
  "image": {"repo": "aether-hello", "dockerfile": "examples/hello-module/Dockerfile", "target": null,
            "context": "examples/hello-module", "version_file": "examples/hello-module/IMAGE_VERSION", "env": "HELLO_IMAGE"},
  "extra_images": [],
  "env_prefix": "HELLO",
  "roles": [{"id": "viewer", "label": "Viewer — sees the hello page"},
            {"id": "admin", "label": "Admin — the same page, shown as admin"}],
  "org_roles": [],
  "sso": {"redeem": "/api/auth/portal", "revoke": "/api/auth/portal/revoke"},
  "sync": {"supported": false},
  "laptop": {"host_port_env": "HELLO_HOST_PORT", "default_port": 8790}
}
```

| Field | Required | Rules | What it does |
|---|---|---|---|
| `id` | yes | `^[a-z][a-z0-9]{1,15}$`, equal to the folder name; not `portal`, `api`, `fonts`, `static`, `none` | the module's name in the topology (`--vm ...=hello`), the ticket audience, the portal's role table |
| `name` | yes | plain text, 1-60 characters | tile title |
| `short` | yes | plain text, 1-24 characters | short name in lists and in `sc.py` output |
| `blurb` | no | plain text, up to 300 characters | tile text |
| `icon` | no | a name the portal page has: `radar`, `shield`, `cpu`, `grid`, `lock`, `key`, `users`, `list` | tile icon; anything else shows `grid` |
| `color` | no | two `#rrggbb` values | tile gradient |
| `order` | no | integer, smaller first (default 100) | tile and list order |
| `base_path` | no | one segment, `/[a-z0-9][a-z0-9_-]*` (default `/<id>`); not `/api`, `/fonts`, `/static`, `/portal`, `/login`, `/logout` | the gateway route and URL prefix; unique across modules |
| `service` | yes | compose service name; not `aether-portal`; unique | the service in `vm.yml` the gateway sends traffic to |
| `internal_port` | yes | 1-65535 | the port the module listens on inside its container |
| `health` | yes | path starting with `/`, relative to the base path | health check through the gateway |
| `image.repo` | yes | image name **without** tag; `{hub}/` stands for the Docker Hub user (`SC_HUB_USER`, default `tapasvi11qwe`) | image name in `.env` and in bundles |
| `image.dockerfile`, `image.context`, `image.target` | `dockerfile` yes | paths relative to the repository root; `context` default `.`; `target` optional | how `sc.py build <id>` builds it |
| `image.version_file` | no | path to a file holding the version | the tag `sc.py build` adds beside `:latest` |
| `image.env` | yes | env key name, e.g. `HELLO_IMAGE` | the `.env` key `vm.yml` / `laptop.yml` read the image from (`image: ${HELLO_IMAGE:-...}`) |
| `extra_images` | no | list of image names with tag | more images the VM needs (VulnManagement: `postgres:16-alpine`); carried in the bundle |
| `env_prefix` | yes | `^[A-Z][A-Z0-9]{1,15}$` (no `_`); unique | names `PORTAL_<PREFIX>_SECRET` (and the portal's `PORTAL_<PREFIX>_URL` / `_INTERNAL_URL` overrides) and the default `<PREFIX>_HOST_PORT` |
| `roles` | yes | 1-16 of `{"id": ^[a-z][a-z0-9_]{0,15}$, "label": text}`; not `none`; distinct | the roles an admin can pick; `none` (module off) is added by the portal |
| `org_roles` | no | ids from `roles`; at least one role must stay outside this list | roles that need an organization (VulnManagement: `oem`, `msp`) |
| `sso.redeem`, `sso.revoke` | yes | paths starting with `/`, relative to the base path | where the portal sends the browser with a ticket, and where it posts the revoke |
| `sync` | no | `{"supported": false}` or the sync object below | laptop -> VM push and the mode switch |
| `laptop.host_port_env`, `laptop.default_port` | no | env key name; port (default `<PREFIX>_HOST_PORT`, `internal_port`) | the laptop's published port, used by `sc.py up laptop` for the health check and the printed address |
| `laptop.service` | no | default `service` | the laptop's service name, if different |
| `laptop.env`, `vm.env` | no | `{"KEY": "value"}` or `{"KEY": {"secret": "SECRET_NAME"}}` | extra keys `sc.py setup` writes into the laptop's / each VM's `.env`. A `secret` is made once in `deploy/secrets.env` (EASM's `EASM_VM_ADMIN_PASSWORD`, for example) |
| `laptop.legacy_volumes`, `vm.legacy_volumes` | no | see the VulnManagement and Prism entries | point the module at an older volume when one is found (upgrades of older installs) |

Use `"label": "Role — what it may do"`: the part before ` — ` is the short name the portal shows in lists.

### `vm.yml`

The hello module's, with what each line is for:

```yaml
services:
  aether-hello:                         # = module.json "service"
    image: ${HELLO_IMAGE:-aether-hello:latest}   # = image.env; sc.py writes HELLO_IMAGE into the VM's .env
    pull_policy: never                  # the VM has no registry: images come from the bundle
    restart: unless-stopped
    container_name: aether-hello        # fixed name: logs, docker exec, upgrades in place
    environment:
      HELLO_PORT: "8790"                # = internal_port
      HELLO_BASE_PATH: /hello           # = base_path
      HELLO_TRUST_PROXY: "1"            # behind the gateway: believe X-Forwarded-Proto
      PORTAL_SECRET: ${PORTAL_HELLO_SECRET:-}   # PORTAL_<env_prefix>_SECRET, written by sc.py
      PORTAL_URL: ${PORTAL_URL:-/}      # "/" on the portal VM, the portal VM's address elsewhere
    networks: [apps]                    # internal network: the gateway reaches it, nothing leaves the VM
```

Rules:

- No `ports:` on a VM. The gateway is the only published port.
- Join `apps`. Join `egress` only in `normal.yml`, and only if normal mode must reach something outside the VM.
- Give volumes a fixed `name:` so the data survives upgrades and moving folders (`volumes: {hello-data: {name: aether-hello-vm-data}}`).
- Any value that differs per install comes from `.env` as `${KEY:-default}`; `sc.py` writes the keys (`image.env`,
  `PORTAL_<PREFIX>_SECRET`, `PORTAL_URL`, `PORTAL_ONLY`, `TZ`, the `vm.env` keys, the sync token).
- Several services are fine (VulnManagement has `vuln-db`, a one-shot `vuln-data-perms` and `aether-vuln`). Their
  container names must not clash with other modules'.

### `normal.yml`

An override merged on top of `vm.yml` when the module's mode is `normal`. For a module with sync it clears the
read-only role, for example (Prism):

```yaml
services:
  aether-edr:
    environment:
      EDR_ROLE: ""
    networks: [apps, egress]            # only if normal mode needs to reach outside the VM
```

### `laptop.yml`

The full console on the laptop. Paths are relative to `deploy/laptop/` (the laptop's project directory):

```yaml
services:
  aether-hello:
    image: ${HELLO_IMAGE:-aether-hello:latest}
    pull_policy: missing                # build it first (sc.py build hello) until it is on a registry
    restart: unless-stopped
    container_name: aether-hello
    ports:
      - "${BIND_ADDR:-127.0.0.1}:${HELLO_HOST_PORT:-8790}:8790"   # = laptop.host_port_env / default_port
    environment:
      HELLO_PORT: "8790"
      HELLO_BASE_PATH: /hello
      PORTAL_SECRET: ${PORTAL_HELLO_SECRET:-}
      PORTAL_URL: ${PORTAL_URL:-/}
```

Every module in `deploy/modules/` runs on the laptop (`sc.py up laptop` merges every `laptop.yml`), placed on a VM
or not. Its image must therefore exist on the laptop: build it before `up laptop`.

### Optional: laptop -> VM sync

For a module whose laptop console should fill a read-only copy on the VM, like EASM, VulnManagement and Prism:

```json
"sync": {"supported": true, "role_env": "EDR_ROLE", "mode_env": "EDR_MODE",
         "url_env": "EDR_MIRROR_URL", "token_env": "EDR_MIRROR_TOKEN", "token_prefix": "edm_",
         "command": ["python", "-m", "app.mirror"], "container": "aether-edr"}
```

| Field | What `sc.py` does with it |
|---|---|
| `url_env` | writes the push URL into the laptop's `.env`: the module's VM address + base path (empty when the module is on no VM). `laptop.yml` must pass it to the container |
| `token_env`, `token_prefix` | makes one random token (`deploy/secrets.env`) and writes it into the laptop's `.env` and the module's VM `.env`. Both `laptop.yml` and `vm.yml` must pass it on |
| `mode_env` | writes `<mode_env>=sync` into the VM's `.env`; `sc.py mode <id> normal` sets it to `normal` and adds `normal.yml` |
| `role_env` | documentation of the variable that `vm.yml` sets to the read-only role and `normal.yml` clears |
| `command`, `container` | `sc.py sync check|push|status` runs `docker exec <container> <command> --check|--push-now|--status` on the laptop. The command must accept those three flags |

What the module itself must do: the laptop side pushes when `url_env` and `token_env` are set; the VM side, in its
read-only role, accepts pushes only with the bearer token, refuses all other writes, keeps its own users, and refuses
pushes in normal mode. The existing modules' mirror code (`easm/mirror.py`, `vuln/backend/app/mirror.py`,
`edr/app/mirror.py`) shows the protocol.

## 3. How the module appears in the portal

Nothing to do in the portal. `sc.py setup` writes the portal VM's `modules.json` from every **placed** module's
`module.json` (name, short, blurb, icon, colours, order, roles, org roles, SSO paths, base path) plus its addresses,
and puts `PORTAL_<PREFIX>_SECRET` into the portal VM's `.env`. The portal reads the file at start, so after the next
`up` on the portal VM:

- the module has a tile on the home page (for users who have it switched on);
- **Users -> edit** shows it with an on/off switch and its roles; switching it on without picking a role gives the
  first role in the list;
- every existing user, the admins included, has it **off** until an admin switches it on. A portal made from scratch
  gives its first `admin` the module's `admin` role (or its last role that needs no organization);
- the tile shows **not set up** while the portal has no secret for it (32+ characters).

Check what the portal will offer:

```bash
docker exec aether-portal python -m portal --list-modules        # on the portal VM
```

```
modules (/etc/aether/modules.json):
  easm             Aether EASM  env PORTAL_EASM_*  base /easm  roles viewer, admin
  ...
  hello            Hello module  env PORTAL_HELLO_*  base /hello  roles viewer, admin
```

A skipped entry prints `problem: ...` with the reason, and the command exits 1. On the laptop the same check runs
against a generated file, with the plain Python of WSL (the check uses the standard library only):
`SC_MODULES_FILE=deploy/out/vm1/modules.json python3 -m portal --list-modules` (in the repository folder).

## 4. Step by step: the hello module

On the laptop, in the repository folder.

**1. Add the folder.**

```bash
cp -r examples/hello-module/module deploy/modules/hello
python3 scripts/sc.py modules
```

`hello` is listed, `laptop only (not on a VM)` for now. A mistake in `module.json` makes `setup`, `build`, `bundle`
and `up` stop with `deploy/modules/ has problems:` and the reason; `modules` and `doctor` print it as a `!` line.

**2. Build the image.**

```bash
python3 scripts/sc.py build hello          # aether-hello:1 and aether-hello:latest
```

(The image name has no Docker Hub user: it is never pulled, only built and carried in bundles.)

**3. Place it on a VM.** Run `setup` with the same `--vm` list as before, in the same order, adding `hello` to one VM:

```bash
python3 scripts/sc.py setup --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8080=vuln,edr,hello
# one VM: python3 scripts/sc.py setup      (with one VM, a new module goes on it by itself; or --vm 10.0.0.11)
```

This makes `PORTAL_HELLO_SECRET`, adds a `/hello` route to that VM's Caddyfile, adds `hello` to the portal's
`modules.json`, and adds `HELLO_IMAGE` and the secret to the right `.env` files.

**4. Start it on the laptop** (optional, but `up laptop` starts every module anyway):

```bash
python3 scripts/sc.py up laptop            # Hello http://127.0.0.1:8790/hello/
```

The laptop has no portal by default, so the hello page there only says "You are not signed in". That is expected.

**5. Bundle.** Both the VM that gets the module and the portal VM need a new bundle:

```bash
python3 scripts/sc.py bundle all           # or: bundle vm2 and bundle vm1
```

**6. Install on the VMs.** On the portal VM and on the module's VM, in the new folders:

```bash
python3 sc.py load && python3 sc.py up
```

`up` keeps each installed `.env` and adds the new keys: on the module's VM it prints
`from the new bundle: HELLO_IMAGE` and `added from the bundle: PORTAL_HELLO_SECRET`, on the portal VM
`added from the bundle: PORTAL_HELLO_SECRET`. On the module's VM it then waits for
`Hello module: up (http://127.0.0.1:8080/hello/api/health)`.

**7. Give access.** Portal -> **Users** -> edit a user -> switch **Hello module** on and pick `viewer` or `admin`.
Do the same for your own admin account: it starts with the module off too. The tile appears; clicking it opens
`/hello/` on its VM, signed in, showing your name and role.

**8. Check a sign-out.** Switch the module off for a test user who has it open: the portal posts the revoke, and
when that user reloads the hello page it says "You are not signed in". The portal's **Audit** page shows
`revoke push hello`.

Tests of the example: `python -m pytest examples/hello-module/test_hello.py -q` (mint a ticket, sign in, revoke).

## 5. Removing a module

1. Run `setup` with the module left out of every `--vm` (it stays on the laptop), or delete its folder from
   `deploy/modules/` (gone everywhere, the laptop included).
2. `bundle all`, then `load` and `up` on the affected VMs and the portal VM. `up` removes the module's containers
   (`--remove-orphans`); **its volumes stay** until you remove them (`docker volume rm`).
3. In the portal the tile disappears. Users' access rows for the module are kept but ignored, so putting the module
   back later restores who had which role.

## 6. Checklist

- [ ] `python3 scripts/sc.py modules` lists the module without `!` lines.
- [ ] `GET <base><health>` answers 200 through the gateway.
- [ ] Sign-in from the portal tile works; a reloaded or old ticket link is refused.
- [ ] Switching the module off for a user ends their session there (`revoke push` in the audit log is `ok`).
- [ ] A signed-out visit to `/<base>/` goes to `PORTAL_URL/?app=<id>` and comes back after sign-in.
- [ ] The container has no published port on the VM and sits on `apps` only (in sync / default mode).
- [ ] Volumes have fixed names.
- [ ] `docker exec aether-portal python -m portal --list-modules` on the portal VM shows it with the right roles.
